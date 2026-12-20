//! Multi-sample deterministic seeded `proptest` form builders for [`super::IpcControlPrincipalProduct`] and [`super::IpcFrameEnvelopeProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::interface::{
    IPC_FRAME_ENVELOPE_BASE_HEADER_BYTES, IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES,
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParams,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct, IpcControlPrincipalView,
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeConstructorParams,
    IpcFrameEnvelopeFormDescriptor, IpcFrameEnvelopeProduct, IpcFrameEnvelopeView,
    IpcPrincipalAuthMechanism, MAX_CONTROL_AUTH_TOKEN_BYTES, MIN_CONTROL_AUTH_TOKEN_BYTES,
};
use super::mock_proptest::{
    MAX_PROPTEST_PAYLOAD_BODY_BYTES, arb_frame_bound_form_descriptor, arb_non_zero_fixed_bytes,
    arb_operation_for_envelope_form, arb_principal_for_form, arb_valid_timestamp,
};

/// Multi-sample `proptest` strategy covering every closed [`IpcControlPrincipalFormDescriptor`] variant and token bound.
pub fn arb_control_principal_form_descriptor() -> BoxedStrategy<IpcControlPrincipalFormDescriptor> {
    let principal_form = prop_oneof![
        Just(PrincipalIdFormDescriptor::EvmBytes20),
        Just(PrincipalIdFormDescriptor::ProtocolBytes64),
    ];
    let token_len = prop_oneof![
        Just(MIN_CONTROL_AUTH_TOKEN_BYTES),
        Just(MAX_CONTROL_AUTH_TOKEN_BYTES),
        MIN_CONTROL_AUTH_TOKEN_BYTES..=MAX_CONTROL_AUTH_TOKEN_BYTES,
    ];
    let peer_creds = (principal_form.clone(), any::<bool>()).prop_map(
        |(principal_form, allows_local_presence_escalation)| {
            IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
                principal_form,
                allows_local_presence_escalation,
            }
        },
    );
    let token_file = (principal_form, token_len, any::<bool>()).prop_map(
        |(principal_form, declared_byte_length, allows_local_presence_escalation)| {
            IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
                principal_form,
                token_secret_form: SecretFormDescriptor::VerificationSecret {
                    declared_byte_length,
                },
                allows_local_presence_escalation,
            }
        },
    );
    prop_oneof![
        Just(IpcControlPrincipalFormDescriptor::PackageCallerOnly),
        peer_creds,
        token_file,
    ]
    .boxed()
}

/// Multi-sample `proptest` form builder producing valid [`IpcControlPrincipalProduct`] instances under `form_descriptor`.
pub fn arb_ipc_control_principal_product_for_form(
    form_descriptor: IpcControlPrincipalFormDescriptor,
) -> BoxedStrategy<IpcControlPrincipalProduct> {
    match form_descriptor {
        IpcControlPrincipalFormDescriptor::PackageCallerOnly => Just(())
            .prop_map(move |()| {
                IpcControlPrincipalProduct::try_new(IpcControlPrincipalConstructorParams {
                    form_descriptor,
                    view: IpcControlPrincipalView {
                        authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
                        auth_mechanism: IpcPrincipalAuthMechanism::UnauthenticatedLocal,
                        principal: None,
                        auth_token: None,
                    },
                })
                .expect("generated PackageCallerOnly principal satisfies form invariants")
            })
            .boxed(),
        IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
            principal_form,
            allows_local_presence_escalation,
        } => {
            let tier_strat = if allows_local_presence_escalation {
                prop_oneof![
                    Just(IpcCallerAuthorityTier::AnyLocalCaller),
                    Just(IpcCallerAuthorityTier::ControlPrincipal),
                    Just(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence),
                ]
                .boxed()
            } else {
                prop_oneof![
                    Just(IpcCallerAuthorityTier::AnyLocalCaller),
                    Just(IpcCallerAuthorityTier::ControlPrincipal),
                ]
                .boxed()
            };
            (tier_strat, arb_principal_for_form(principal_form))
                .prop_map(move |(authority_tier, principal)| {
                    IpcControlPrincipalProduct::try_new(IpcControlPrincipalConstructorParams {
                        form_descriptor,
                        view: IpcControlPrincipalView {
                            authority_tier,
                            auth_mechanism: IpcPrincipalAuthMechanism::OsPeerCredentials,
                            principal: Some(principal),
                            auth_token: None,
                        },
                    })
                    .expect("generated ControlPrincipalPeerCreds satisfies form invariants")
                })
                .boxed()
        }
        IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
            principal_form,
            token_secret_form,
            allows_local_presence_escalation,
        } => {
            let tier_strat = if allows_local_presence_escalation {
                prop_oneof![
                    Just(IpcCallerAuthorityTier::AnyLocalCaller),
                    Just(IpcCallerAuthorityTier::ControlPrincipal),
                    Just(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence),
                ]
                .boxed()
            } else {
                prop_oneof![
                    Just(IpcCallerAuthorityTier::AnyLocalCaller),
                    Just(IpcCallerAuthorityTier::ControlPrincipal),
                ]
                .boxed()
            };
            let token_len = token_secret_form.declared_byte_length();
            (
                tier_strat,
                arb_principal_for_form(principal_form),
                collection::vec(any::<u8>(), token_len),
            )
                .prop_map(move |(authority_tier, principal, secret_bytes)| {
                    let token = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(token_secret_form),
                        secret_bytes: Some(secret_bytes),
                    });
                    IpcControlPrincipalProduct::try_new(IpcControlPrincipalConstructorParams {
                        form_descriptor,
                        view: IpcControlPrincipalView {
                            authority_tier,
                            auth_mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
                            principal: Some(principal),
                            auth_token: Some(token),
                        },
                    })
                    .expect("generated ControlPrincipalTokenFile satisfies form invariants")
                })
                .boxed()
        }
    }
}

/// Multi-sample `proptest` form builder producing valid [`IpcControlPrincipalProduct`] instances across all forms.
pub fn arb_ipc_control_principal_product() -> BoxedStrategy<IpcControlPrincipalProduct> {
    arb_control_principal_form_descriptor()
        .prop_flat_map(arb_ipc_control_principal_product_for_form)
        .boxed()
}

/// Multi-sample `proptest` strategy covering all valid [`IpcFrameEnvelopeFormDescriptor`] combinations.
pub fn arb_frame_envelope_form_descriptor() -> BoxedStrategy<IpcFrameEnvelopeFormDescriptor> {
    let direction = prop_oneof![
        Just(IpcFrameDirection::Inbound),
        Just(IpcFrameDirection::Outbound),
    ];
    let tier_and_key = prop_oneof![
        Just((IpcCallerAuthorityTier::AnyLocalCaller, false)),
        Just((IpcCallerAuthorityTier::ControlPrincipal, false)),
        Just((IpcCallerAuthorityTier::ControlPrincipal, true)),
        Just((
            IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            false
        )),
        Just((
            IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            true
        )),
    ];
    (direction, arb_frame_bound_form_descriptor(), tier_and_key)
        .prop_map(
            |(direction, frame_bound, (authority_tier, requires_idempotency_key))| {
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction,
                    frame_bound,
                    authority_tier,
                    requires_idempotency_key,
                }
            },
        )
        .boxed()
}

/// Multi-sample `proptest` form builder producing valid [`IpcFrameEnvelopeProduct`] instances under `form_descriptor`.
pub fn arb_ipc_frame_envelope_product_for_form(
    form_descriptor: IpcFrameEnvelopeFormDescriptor,
) -> BoxedStrategy<IpcFrameEnvelopeProduct> {
    let IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction,
        frame_bound,
        authority_tier,
        requires_idempotency_key,
    } = form_descriptor;
    let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes,
        max_outbound_frame_bytes,
        ..
    } = frame_bound;
    let dir_max = match direction {
        IpcFrameDirection::Inbound => max_inbound_frame_bytes,
        IpcFrameDirection::Outbound => max_outbound_frame_bytes,
    };
    let header_bytes = if requires_idempotency_key {
        IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES
    } else {
        IPC_FRAME_ENVELOPE_BASE_HEADER_BYTES
    };
    let max_body_for_bound = usize::try_from(dir_max)
        .unwrap_or(MAX_PROPTEST_PAYLOAD_BODY_BYTES)
        .saturating_sub(header_bytes)
        .min(MAX_PROPTEST_PAYLOAD_BODY_BYTES);
    let body_strat = prop_oneof![
        Just(Vec::new()),
        Just(vec![0xAA_u8; max_body_for_bound]),
        collection::vec(any::<u8>(), 0..=max_body_for_bound),
    ];
    let scope_strat = prop_oneof![
        Just(IdempotencyScopeKind::SagaRun),
        Just(IdempotencyScopeKind::StageExecution),
        Just(IdempotencyScopeKind::InnerFamilyCall),
        Just(IdempotencyScopeKind::SagaCompensation),
        Just(IdempotencyScopeKind::SagaFinalizer),
    ];
    (
        arb_operation_for_envelope_form(authority_tier, requires_idempotency_key),
        arb_non_zero_fixed_bytes::<CORRELATION_ID_BYTE_LENGTH>(),
        scope_strat,
        arb_non_zero_fixed_bytes::<STAGE_IDENTITY_DIGEST_BYTE_LENGTH>(),
        arb_valid_timestamp(),
        body_strat,
    )
        .prop_map(
            move |(
                operation,
                correlation_id,
                scope_kind,
                stage_digest,
                issued_at,
                payload_body,
            )| {
                let idempotency_key = if requires_idempotency_key {
                    Some(build_stage_idempotency_key(
                        StageIdempotencyKeyConstructorParamsOverrides {
                            scope_kind: Some(scope_kind),
                            correlation_id: Some(correlation_id),
                            stage_identity_digest: Some(stage_digest),
                            issued_at_unix_millis: Some(issued_at),
                        },
                    ))
                } else {
                    None
                };
                IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
                    form_descriptor,
                    view: IpcFrameEnvelopeView {
                        direction,
                        operation,
                        correlation_id,
                        idempotency_key,
                        payload_body,
                    },
                })
                .expect("generated frame envelope view satisfies form invariants")
            },
        )
        .boxed()
}

/// Multi-sample `proptest` form builder producing valid [`IpcFrameEnvelopeProduct`] instances across all forms.
pub fn arb_ipc_frame_envelope_product() -> BoxedStrategy<IpcFrameEnvelopeProduct> {
    arb_frame_envelope_form_descriptor()
        .prop_flat_map(arb_ipc_frame_envelope_product_for_form)
        .boxed()
}
