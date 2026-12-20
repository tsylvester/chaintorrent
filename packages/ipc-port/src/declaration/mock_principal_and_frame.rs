//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`] control-principal and frame-envelope products.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdFormDescriptor};

use super::interface::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParams,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalMetadataView, IpcControlPrincipalProduct,
    IpcControlPrincipalReceiptParams, IpcControlPrincipalView, IpcFrameDirection,
    IpcFrameEnvelopeConstructorParams, IpcFrameEnvelopeFormDescriptor, IpcFrameEnvelopeProduct,
    IpcFrameEnvelopeReceiptParams, IpcFrameEnvelopeView, IpcOperationIdentifier,
    IpcPrincipalAuthMechanism, RawIpcControlPrincipalMetadataDecodeParams,
    RawIpcFrameEnvelopeDecodeParams,
};
use super::mock::{default_frame_bound, default_token_secret_form};
use super::mock_products::{
    DEFAULT_CORRELATION_ID_BYTE, DEFAULT_PAYLOAD_BODY, build_control_auth_token_for_form,
    build_principal_for_form,
};

/// Optional field overrides for [`build_ipc_control_principal_view`].
#[derive(Debug, Default)]
pub struct IpcControlPrincipalViewOverrides {
    /// Optional replacement caller authority tier.
    pub authority_tier: Option<IpcCallerAuthorityTier>,
    /// Optional replacement authentication mechanism.
    pub auth_mechanism: Option<IpcPrincipalAuthMechanism>,
    /// Optional replacement `Option<PrincipalId>`.
    pub principal: Option<Option<PrincipalId>>,
    /// Optional replacement `Option<SecretWrapper>` auth token.
    pub auth_token: Option<Option<SecretWrapper>>,
}

/// Builds a valid [`IpcControlPrincipalView`] (defaults to `ControlPrincipalPeerCreds` with `ControlPrincipalWithLocalPresence`).
#[must_use]
pub fn build_ipc_control_principal_view(
    overrides: IpcControlPrincipalViewOverrides,
) -> IpcControlPrincipalView {
    let auth_mechanism = overrides
        .auth_mechanism
        .unwrap_or(IpcPrincipalAuthMechanism::OsPeerCredentials);
    let authority_tier = overrides.authority_tier.unwrap_or(match auth_mechanism {
        IpcPrincipalAuthMechanism::UnauthenticatedLocal => IpcCallerAuthorityTier::AnyLocalCaller,
        IpcPrincipalAuthMechanism::OsPeerCredentials
        | IpcPrincipalAuthMechanism::UserOnlyTokenFile => {
            IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
        }
    });
    let principal = overrides.principal.unwrap_or_else(|| match auth_mechanism {
        IpcPrincipalAuthMechanism::UnauthenticatedLocal => None,
        IpcPrincipalAuthMechanism::OsPeerCredentials
        | IpcPrincipalAuthMechanism::UserOnlyTokenFile => Some(build_principal_for_form(
            PrincipalIdFormDescriptor::EvmBytes20,
        )),
    });
    let auth_token = overrides
        .auth_token
        .unwrap_or_else(|| match auth_mechanism {
            IpcPrincipalAuthMechanism::UnauthenticatedLocal
            | IpcPrincipalAuthMechanism::OsPeerCredentials => None,
            IpcPrincipalAuthMechanism::UserOnlyTokenFile => Some(
                build_control_auth_token_for_form(default_token_secret_form()),
            ),
        });
    IpcControlPrincipalView {
        authority_tier,
        auth_mechanism,
        principal,
        auth_token,
    }
}

/// Optional field overrides for [`build_ipc_control_principal_metadata_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct IpcControlPrincipalMetadataViewOverrides {
    /// Optional replacement caller authority tier.
    pub authority_tier: Option<IpcCallerAuthorityTier>,
    /// Optional replacement authentication mechanism.
    pub auth_mechanism: Option<IpcPrincipalAuthMechanism>,
    /// Optional replacement `Option<PrincipalId>`.
    pub principal: Option<Option<PrincipalId>>,
    /// Optional replacement secret-token presence flag.
    pub has_secret_auth_token: Option<bool>,
}

/// Builds a valid [`IpcControlPrincipalMetadataView`].
#[must_use]
pub fn build_ipc_control_principal_metadata_view(
    overrides: IpcControlPrincipalMetadataViewOverrides,
) -> IpcControlPrincipalMetadataView {
    let auth_mechanism = overrides
        .auth_mechanism
        .unwrap_or(IpcPrincipalAuthMechanism::OsPeerCredentials);
    IpcControlPrincipalMetadataView {
        authority_tier: overrides
            .authority_tier
            .unwrap_or(IpcCallerAuthorityTier::ControlPrincipal),
        auth_mechanism,
        principal: overrides.principal.unwrap_or_else(|| {
            Some(build_principal_for_form(
                PrincipalIdFormDescriptor::EvmBytes20,
            ))
        }),
        has_secret_auth_token: overrides
            .has_secret_auth_token
            .unwrap_or(auth_mechanism.requires_secret_token()),
    }
}

/// Optional field overrides for [`build_ipc_control_principal_constructor_params`] and [`build_ipc_control_principal_product`].
#[derive(Debug, Default)]
pub struct IpcControlPrincipalConstructorParamsOverrides {
    /// Optional replacement control-principal form descriptor.
    pub form_descriptor: Option<IpcControlPrincipalFormDescriptor>,
    /// Optional replacement control-principal view.
    pub view: Option<IpcControlPrincipalView>,
}

/// Builds valid [`IpcControlPrincipalConstructorParams`] consistent with `form_descriptor`.
#[must_use]
pub fn build_ipc_control_principal_constructor_params(
    overrides: IpcControlPrincipalConstructorParamsOverrides,
) -> IpcControlPrincipalConstructorParams {
    let form_descriptor = overrides.form_descriptor.unwrap_or(
        IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            allows_local_presence_escalation: true,
        },
    );
    let view = overrides.view.unwrap_or_else(|| match form_descriptor {
        IpcControlPrincipalFormDescriptor::PackageCallerOnly => IpcControlPrincipalView {
            authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
            auth_mechanism: IpcPrincipalAuthMechanism::UnauthenticatedLocal,
            principal: None,
            auth_token: None,
        },
        IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
            principal_form,
            allows_local_presence_escalation,
        } => IpcControlPrincipalView {
            authority_tier: if allows_local_presence_escalation {
                IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
            } else {
                IpcCallerAuthorityTier::ControlPrincipal
            },
            auth_mechanism: IpcPrincipalAuthMechanism::OsPeerCredentials,
            principal: Some(build_principal_for_form(principal_form)),
            auth_token: None,
        },
        IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
            principal_form,
            token_secret_form,
            allows_local_presence_escalation,
        } => IpcControlPrincipalView {
            authority_tier: if allows_local_presence_escalation {
                IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
            } else {
                IpcCallerAuthorityTier::ControlPrincipal
            },
            auth_mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
            principal: Some(build_principal_for_form(principal_form)),
            auth_token: Some(build_control_auth_token_for_form(token_secret_form)),
        },
    });
    IpcControlPrincipalConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`IpcControlPrincipalProduct`] via [`IpcControlPrincipalProduct::try_new`].
#[must_use]
pub fn build_ipc_control_principal_product(
    overrides: IpcControlPrincipalConstructorParamsOverrides,
) -> IpcControlPrincipalProduct {
    IpcControlPrincipalProduct::try_new(build_ipc_control_principal_constructor_params(overrides))
        .expect("built IpcControlPrincipalConstructorParams satisfy principal invariants")
}

/// Optional field overrides for [`build_ipc_control_principal_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IpcControlPrincipalReceiptParamsOverrides {
    /// Optional replacement accepted control-principal form descriptor.
    pub accepted_form: Option<IpcControlPrincipalFormDescriptor>,
}

/// Builds valid [`IpcControlPrincipalReceiptParams`].
#[must_use]
pub fn build_ipc_control_principal_receipt_params(
    overrides: IpcControlPrincipalReceiptParamsOverrides,
) -> IpcControlPrincipalReceiptParams {
    IpcControlPrincipalReceiptParams {
        accepted_form: overrides.accepted_form.unwrap_or(
            IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                allows_local_presence_escalation: true,
            },
        ),
    }
}

/// Optional field overrides for [`build_raw_ipc_control_principal_metadata_decode_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RawIpcControlPrincipalMetadataDecodeParamsOverrides {
    /// Optional replacement accepted control-principal form descriptor.
    pub accepted_form: Option<IpcControlPrincipalFormDescriptor>,
}

/// Builds [`RawIpcControlPrincipalMetadataDecodeParams`] over a caller-handed byte slice.
#[must_use]
pub fn build_raw_ipc_control_principal_metadata_decode_params<'a>(
    raw_bytes: &'a [u8],
    overrides: RawIpcControlPrincipalMetadataDecodeParamsOverrides,
) -> RawIpcControlPrincipalMetadataDecodeParams<'a> {
    RawIpcControlPrincipalMetadataDecodeParams {
        accepted_form: overrides.accepted_form.unwrap_or(
            IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                allows_local_presence_escalation: true,
            },
        ),
        raw_bytes,
    }
}

/// Optional field overrides for [`build_ipc_frame_envelope_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct IpcFrameEnvelopeViewOverrides {
    /// Optional replacement frame direction.
    pub direction: Option<IpcFrameDirection>,
    /// Optional replacement IPC operation identifier.
    pub operation: Option<IpcOperationIdentifier>,
    /// Optional replacement `32`-byte correlation identifier.
    pub correlation_id: Option<[u8; CORRELATION_ID_BYTE_LENGTH]>,
    /// Optional replacement `Option<StageIdempotencyKey>`.
    pub idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement canonical payload body bytes.
    pub payload_body: Option<Vec<u8>>,
}

/// Builds a valid [`IpcFrameEnvelopeView`] (defaults to `Inbound`, `JobRepair` with matching `StageIdempotencyKey`).
#[must_use]
pub fn build_ipc_frame_envelope_view(
    overrides: IpcFrameEnvelopeViewOverrides,
) -> IpcFrameEnvelopeView {
    let operation = overrides
        .operation
        .unwrap_or(IpcOperationIdentifier::JobRepair);
    let correlation_id = overrides
        .correlation_id
        .unwrap_or([DEFAULT_CORRELATION_ID_BYTE; CORRELATION_ID_BYTE_LENGTH]);
    let idempotency_key = overrides.idempotency_key.unwrap_or_else(|| {
        if operation.is_mutating() {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some(correlation_id),
                    ..Default::default()
                },
            ))
        } else {
            None
        }
    });
    IpcFrameEnvelopeView {
        direction: overrides.direction.unwrap_or(IpcFrameDirection::Inbound),
        operation,
        correlation_id,
        idempotency_key,
        payload_body: overrides
            .payload_body
            .unwrap_or_else(|| DEFAULT_PAYLOAD_BODY.to_vec()),
    }
}

/// Optional field overrides for [`build_ipc_frame_envelope_constructor_params`] and [`build_ipc_frame_envelope_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct IpcFrameEnvelopeConstructorParamsOverrides {
    /// Optional replacement frame envelope form descriptor.
    pub form_descriptor: Option<IpcFrameEnvelopeFormDescriptor>,
    /// Optional replacement frame envelope view.
    pub view: Option<IpcFrameEnvelopeView>,
}

/// Builds valid [`IpcFrameEnvelopeConstructorParams`] consistent with `form_descriptor`.
#[must_use]
pub fn build_ipc_frame_envelope_constructor_params(
    overrides: IpcFrameEnvelopeConstructorParamsOverrides,
) -> IpcFrameEnvelopeConstructorParams {
    let form_descriptor = overrides.form_descriptor.unwrap_or(
        IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
            direction: IpcFrameDirection::Inbound,
            frame_bound: default_frame_bound(),
            authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
            requires_idempotency_key: true,
        },
    );
    let IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction,
        authority_tier,
        requires_idempotency_key,
        ..
    } = form_descriptor;
    let default_operation = match (authority_tier, requires_idempotency_key) {
        (IpcCallerAuthorityTier::AnyLocalCaller, _) => IpcOperationIdentifier::PackageResolve,
        (IpcCallerAuthorityTier::ControlPrincipal, false) => IpcOperationIdentifier::StatusHealth,
        (IpcCallerAuthorityTier::ControlPrincipal, true) => IpcOperationIdentifier::JobRepair,
        (IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence, false) => {
            IpcOperationIdentifier::StatusHealth
        }
        (IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence, true) => {
            IpcOperationIdentifier::IdentityCreate
        }
    };
    let view = overrides.view.unwrap_or_else(|| {
        build_ipc_frame_envelope_view(IpcFrameEnvelopeViewOverrides {
            direction: Some(direction),
            operation: Some(default_operation),
            ..Default::default()
        })
    });
    IpcFrameEnvelopeConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`IpcFrameEnvelopeProduct`] via [`IpcFrameEnvelopeProduct::try_new`].
#[must_use]
pub fn build_ipc_frame_envelope_product(
    overrides: IpcFrameEnvelopeConstructorParamsOverrides,
) -> IpcFrameEnvelopeProduct {
    IpcFrameEnvelopeProduct::try_new(build_ipc_frame_envelope_constructor_params(overrides))
        .expect("built IpcFrameEnvelopeConstructorParams satisfy frame envelope invariants")
}

/// Optional field overrides for [`build_ipc_frame_envelope_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IpcFrameEnvelopeReceiptParamsOverrides {
    /// Optional replacement accepted frame envelope form descriptor.
    pub accepted_form: Option<IpcFrameEnvelopeFormDescriptor>,
}

/// Builds valid [`IpcFrameEnvelopeReceiptParams`].
#[must_use]
pub fn build_ipc_frame_envelope_receipt_params(
    overrides: IpcFrameEnvelopeReceiptParamsOverrides,
) -> IpcFrameEnvelopeReceiptParams {
    IpcFrameEnvelopeReceiptParams {
        accepted_form: overrides.accepted_form.unwrap_or(
            IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                direction: IpcFrameDirection::Inbound,
                frame_bound: default_frame_bound(),
                authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
                requires_idempotency_key: true,
            },
        ),
    }
}

/// Optional field overrides for [`build_raw_ipc_frame_envelope_decode_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RawIpcFrameEnvelopeDecodeParamsOverrides {
    /// Optional replacement accepted frame envelope form descriptor.
    pub accepted_form: Option<IpcFrameEnvelopeFormDescriptor>,
}

/// Builds [`RawIpcFrameEnvelopeDecodeParams`] over a caller-handed byte slice.
#[must_use]
pub fn build_raw_ipc_frame_envelope_decode_params<'a>(
    raw_bytes: &'a [u8],
    overrides: RawIpcFrameEnvelopeDecodeParamsOverrides,
) -> RawIpcFrameEnvelopeDecodeParams<'a> {
    RawIpcFrameEnvelopeDecodeParams {
        accepted_form: overrides.accepted_form.unwrap_or(
            IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                direction: IpcFrameDirection::Inbound,
                frame_bound: default_frame_bound(),
                authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
                requires_idempotency_key: true,
            },
        ),
        raw_bytes,
    }
}
