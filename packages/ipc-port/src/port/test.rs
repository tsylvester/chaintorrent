//! Unit tests proving [`super`] thread-safety and `dyn` object-safety bounds, authority-binding and parameter ordering, move-only input/payload builders and secret-free `Debug`, and presence-confirmation outputs (`XA-01`, `XA-02`, `XA-09`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_evm_bytes20_principal_view, build_principal_id,
};

use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParamsOverrides,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalViewOverrides, IpcFrameDirection,
    IpcFrameEnvelopeConstructorParamsOverrides, IpcFrameEnvelopeFormDescriptor,
    IpcFrameEnvelopeReceiptParamsOverrides, IpcFrameFingerprintParamsOverrides,
    IpcOperationIdentifier, IpcPlanParametersConstructorParamsOverrides,
    IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptParamsOverrides, IpcPrincipalAuthMechanism, MIN_CONTROL_AUTH_TOKEN_BYTES,
    MIN_PRESENCE_NONCE_BYTES, PresenceNonceReceiptParamsOverrides, PresenceNonceViewOverrides,
    SingleUsePresenceNonceConstructorParamsOverrides, build_ipc_control_principal_product,
    build_ipc_control_principal_view, build_ipc_frame_envelope_product,
    build_ipc_frame_envelope_receipt_params, build_ipc_frame_fingerprint_params,
    build_ipc_plan_parameters, build_ipc_presence_receipt_params,
    build_presence_nonce_receipt_params, build_presence_nonce_view,
    build_single_use_presence_nonce,
};

use super::{
    IIpcPort, IpcCallFuture, IpcConfirmedPresenceOutput, IpcConfirmedPresenceOutputOverrides,
    IpcControlPrincipalBinding, IpcControlPrincipalBindingOverrides, IpcInput, IpcInputOverrides,
    IpcOutput, IpcOutputOverrides, IpcPortAuthorityBinding, IpcPortParams, IpcPortParamsOverrides,
    IpcPortPayload, IpcPortPayloadOverrides, IpcPortReturn, IpcPresenceConfirmationOutcome,
    IpcPresenceEscalationBinding, IpcPresenceEscalationBindingOverrides,
    build_ipc_confirmed_presence_output, build_ipc_control_principal_binding, build_ipc_input,
    build_ipc_output, build_ipc_port_params, build_ipc_port_payload,
    build_ipc_presence_escalation_binding,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}
fn assert_send<T: Send>() {}
fn assert_dyn_port_object_safe(_borrowed: &dyn IIpcPort, _boxed: Box<dyn IIpcPort>) {}

struct MarkerPort;

impl IIpcPort for MarkerPort {
    fn invoke<'a>(&'a self, _params: IpcPortParams, _payload: IpcPortPayload) -> IpcCallFuture<'a> {
        Box::pin(async move { Ok(build_ipc_output(IpcOutputOverrides::default())) })
    }
}

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2
/// Contract: every exported boundary record is Send + Sync + 'static, IpcCallFuture is Send, and IIpcPort is dynamically dispatchable across &dyn IIpcPort, Box<dyn IIpcPort>, and Arc<dyn IIpcPort>.
/// Arrange: concrete MarkerPort implementing IIpcPort wrapped behind a reference, Box<dyn IIpcPort>, and Arc<dyn IIpcPort>.
/// Act: evaluate compile-time Send + Sync + 'static trait bounds and object-safe dyn trait coercions.
/// Assert: all boundary records satisfy Send + Sync + 'static, IpcCallFuture satisfies Send, and Arc<dyn IIpcPort> shares ownership across strong-count assertions.
#[test]
fn port_types_satisfy_send_sync_static_and_dyn_object_safety_bounds() {
    // Arrange
    let borrowed = MarkerPort;
    let boxed: Box<dyn IIpcPort> = Box::new(MarkerPort);
    let shared: Arc<dyn IIpcPort> = Arc::new(MarkerPort);
    let shared_clone = Arc::clone(&shared);

    // Act
    assert_send_sync_static::<IpcControlPrincipalBinding>();
    assert_send_sync_static::<IpcPresenceEscalationBinding>();
    assert_send_sync_static::<IpcPortAuthorityBinding>();
    assert_send_sync_static::<IpcPortParams>();
    assert_send_sync_static::<IpcInput>();
    assert_send_sync_static::<IpcPortPayload>();
    assert_send_sync_static::<IpcConfirmedPresenceOutput>();
    assert_send_sync_static::<IpcPresenceConfirmationOutcome>();
    assert_send_sync_static::<IpcOutput>();
    assert_send_sync_static::<IpcPortReturn>();
    assert_send_sync_static::<Box<dyn IIpcPort>>();
    assert_send_sync_static::<Arc<dyn IIpcPort>>();
    assert_send::<IpcCallFuture<'static>>();
    assert_dyn_port_object_safe(&borrowed, boxed);

    // Assert
    assert_eq!(Arc::strong_count(&shared), 2);
    drop(shared_clone);
    assert_eq!(Arc::strong_count(&shared), 1);
} // port_types_satisfy_send_sync_static_and_dyn_object_safety_bounds

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2
/// Contract: IpcPortAuthorityBinding orders PackageCallerOnly < ControlPrincipalOnly < ControlPrincipalWithPresence monotonically and orders same-variant bindings by single-field differences, IpcControlPrincipalBinding infers expected_token_secret_form for ControlPrincipalTokenFile forms unless explicitly overridden, and IpcPortParams deduplicates and orders deterministically in BTreeSet.
/// Arrange: PackageCallerOnly, ControlPrincipalOnly (peer-creds plus explicit-None and inferred-Some token-file variants differing in expected_token_secret_form alone), and ControlPrincipalWithPresence bindings plus corresponding IpcPortParams instances inserted out of order with duplicates.
/// Act: build bindings and params via mock builders, inspect expected_token_secret_form, and collect both authority bindings and port params into BTreeSet collections.
/// Assert: peer-creds binding defaults expected_token_secret_form to None, token-file control binding infers Some(token_secret_form), explicit Some(None) override clears it, and BTreeSet iteration yields strictly ascending cross-variant and single-field order for IpcPortAuthorityBinding and privilege order for IpcPortParams.
#[test]
fn authority_bindings_and_port_params_order_monotonically_and_honor_overrides() {
    // Arrange
    let token_secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
    };
    let peer_binding =
        build_ipc_control_principal_binding(IpcControlPrincipalBindingOverrides::default());
    let token_form = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        token_secret_form,
        allows_local_presence_escalation: false,
    };
    let token_binding = build_ipc_control_principal_binding(IpcControlPrincipalBindingOverrides {
        accepted_principal_forms: Some(BTreeSet::from([token_form])),
        ..IpcControlPrincipalBindingOverrides::default()
    });
    let explicit_none_token_binding =
        build_ipc_control_principal_binding(IpcControlPrincipalBindingOverrides {
            accepted_principal_forms: Some(BTreeSet::from([token_form])),
            expected_token_secret_form: Some(None),
            ..IpcControlPrincipalBindingOverrides::default()
        });
    let escalation_binding =
        build_ipc_presence_escalation_binding(IpcPresenceEscalationBindingOverrides::default());

    let package_authority = IpcPortAuthorityBinding::PackageCallerOnly;
    let control_authority = IpcPortAuthorityBinding::ControlPrincipalOnly(peer_binding.clone());
    let control_token_none_authority =
        IpcPortAuthorityBinding::ControlPrincipalOnly(explicit_none_token_binding.clone());
    let control_token_some_authority =
        IpcPortAuthorityBinding::ControlPrincipalOnly(token_binding.clone());
    let presence_authority =
        IpcPortAuthorityBinding::ControlPrincipalWithPresence(escalation_binding);

    let package_params = build_ipc_port_params(IpcPortParamsOverrides {
        plan_params: Some(build_ipc_plan_parameters(
            IpcPlanParametersConstructorParamsOverrides {
                max_caller_authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
                ..IpcPlanParametersConstructorParamsOverrides::default()
            },
        )),
        authority_binding: Some(package_authority.clone()),
        ..IpcPortParamsOverrides::default()
    });
    let control_params = build_ipc_port_params(IpcPortParamsOverrides {
        plan_params: Some(build_ipc_plan_parameters(
            IpcPlanParametersConstructorParamsOverrides {
                max_caller_authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
                ..IpcPlanParametersConstructorParamsOverrides::default()
            },
        )),
        authority_binding: Some(control_authority.clone()),
        ..IpcPortParamsOverrides::default()
    });
    let presence_params = build_ipc_port_params(IpcPortParamsOverrides::default());

    // Act
    let ordered_authorities: Vec<IpcPortAuthorityBinding> = BTreeSet::from([
        presence_authority.clone(),
        control_token_some_authority.clone(),
        package_authority.clone(),
        control_token_none_authority.clone(),
        control_authority.clone(),
        package_authority.clone(),
    ])
    .into_iter()
    .collect();
    let ordered_params: Vec<IpcPortParams> = BTreeSet::from([
        presence_params.clone(),
        control_params.clone(),
        package_params.clone(),
        presence_params.clone(),
    ])
    .into_iter()
    .collect();

    // Assert
    assert_eq!(peer_binding.expected_token_secret_form, None);
    assert_eq!(
        token_binding.expected_token_secret_form,
        Some(token_secret_form)
    );
    assert_eq!(explicit_none_token_binding.expected_token_secret_form, None);
    assert_eq!(
        ordered_authorities,
        vec![
            package_authority,
            control_authority,
            control_token_none_authority,
            control_token_some_authority,
            presence_authority,
        ]
    );
    assert_eq!(
        ordered_params,
        vec![package_params, control_params, presence_params]
    );
} // authority_bindings_and_port_params_order_monotonically_and_honor_overrides

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2
/// Contract: build_ipc_input and build_ipc_port_payload produce internally aligned idempotency, fingerprint, and TTL defaults, align default inputs to custom idempotency keys, support constant-time Eq in test builds, and never leak raw VerificationSecret token bytes or PresenceConfirmationNonce bytes via Debug.
/// Arrange: two default payloads, one custom-key payload with correlation_id [0x99; 32], and a token-file + presence-nonce payload containing recognizable ASCII token and nonce secrets.
/// Act: decode default and custom-key frames and nonces, recompute expected InputFingerprint, compare payloads for equality, and format the secret-bearing payload with Debug.
/// Assert: default payloads compare equal and differ from custom-key payloads, default frame decodes as Inbound IdentityCreate with correlation and key matching payload.idempotency_key, recomputed fingerprint equals payload.input_fingerprint, custom-key payload aligns frame and nonce correlation, key, and issued_at_unix_millis, observed_at falls strictly inside [issued_at, expires_at) on both payloads, and Debug omits both raw ASCII secret strings while retaining ControlPrincipalTokenFile and DaemonIssuedPendingNonce form descriptors.
#[test]
fn ipc_input_and_payload_builders_align_defaults_and_redact_secret_and_nonce_debug() {
    // Arrange
    let first_default = build_ipc_port_payload(IpcPortPayloadOverrides::default());
    let second_default = build_ipc_port_payload(IpcPortPayloadOverrides::default());
    let custom_correlation = [0x99_u8; CORRELATION_ID_BYTE_LENGTH];
    let custom_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
        correlation_id: Some(custom_correlation),
        issued_at_unix_millis: Some(1_700_100_000_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let custom_payload = build_ipc_port_payload(IpcPortPayloadOverrides {
        idempotency_key: Some(custom_key),
        ..IpcPortPayloadOverrides::default()
    });

    let token_secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
    };
    let token_principal_form = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        token_secret_form,
        allows_local_presence_escalation: true,
    };
    let secret_token_text = b"IPC_CONTROL_TOKEN_SECRET_32BYTES";
    let secret_nonce_text = b"IPC_PRESENCE_NONCE_SECRET_32BYTE";
    let secret_payload = build_ipc_port_payload(IpcPortPayloadOverrides {
        input: Some(build_ipc_input(IpcInputOverrides {
            caller_principal: Some(build_ipc_control_principal_product(
                IpcControlPrincipalConstructorParamsOverrides {
                    form_descriptor: Some(token_principal_form),
                    view: Some(build_ipc_control_principal_view(
                        IpcControlPrincipalViewOverrides {
                            authority_tier: Some(
                                IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                            ),
                            auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
                            principal: Some(Some(build_principal_id(
                                PrincipalIdConstructorParamsOverrides {
                                    form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                                    view: Some(PrincipalIdView::EvmBytes20(
                                        build_evm_bytes20_principal_view(
                                            EvmBytes20PrincipalViewOverrides {
                                                bytes: Some([0x77_u8; EVM_PRINCIPAL_ID_BYTES]),
                                            },
                                        ),
                                    )),
                                },
                            ))),
                            auth_token: Some(Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(token_secret_form),
                                    secret_bytes: Some(secret_token_text.to_vec()),
                                },
                            ))),
                        },
                    )),
                },
            )),
            presence_nonce: Some(Some(build_single_use_presence_nonce(
                SingleUsePresenceNonceConstructorParamsOverrides {
                    form_descriptor: Some(
                        IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
                            nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
                            max_ttl_millis: 30_000,
                            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                            allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
                        },
                    ),
                    view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                        nonce_bytes: Some(secret_nonce_text.to_vec()),
                        ..PresenceNonceViewOverrides::default()
                    })),
                },
            ))),
            ..IpcInputOverrides::default()
        })),
        ..IpcPortPayloadOverrides::default()
    });

    // Act
    let default_frame = first_default
        .input
        .inbound_frame
        .decode_receipt(build_ipc_frame_envelope_receipt_params(
            IpcFrameEnvelopeReceiptParamsOverrides {
                accepted_form: Some(first_default.input.inbound_frame.form_descriptor()),
            },
        ))
        .expect("default inbound frame decodes cleanly");
    let default_nonce = first_default
        .input
        .presence_nonce
        .as_ref()
        .expect("default input carries a pending presence nonce")
        .decode_receipt(build_presence_nonce_receipt_params(
            PresenceNonceReceiptParamsOverrides::default(),
        ))
        .expect("default presence nonce decodes cleanly");
    let recomputed_fingerprint = first_default
        .input
        .inbound_frame
        .input_fingerprint(build_ipc_frame_fingerprint_params(
            IpcFrameFingerprintParamsOverrides::default(),
        ))
        .expect("default frame computes InputFingerprint");
    let custom_frame = custom_payload
        .input
        .inbound_frame
        .decode_receipt(build_ipc_frame_envelope_receipt_params(
            IpcFrameEnvelopeReceiptParamsOverrides {
                accepted_form: Some(custom_payload.input.inbound_frame.form_descriptor()),
            },
        ))
        .expect("custom-key inbound frame decodes cleanly");
    let custom_nonce = custom_payload
        .input
        .presence_nonce
        .as_ref()
        .expect("custom-key input carries a pending presence nonce")
        .decode_receipt(build_presence_nonce_receipt_params(
            PresenceNonceReceiptParamsOverrides::default(),
        ))
        .expect("custom-key presence nonce decodes cleanly");
    let debug_text = format!("{secret_payload:?}");

    // Assert
    assert_eq!(first_default, second_default);
    assert_ne!(first_default, custom_payload);
    assert_eq!(default_frame.direction, IpcFrameDirection::Inbound);
    assert_eq!(
        default_frame.operation,
        IpcOperationIdentifier::IdentityCreate
    );
    assert_eq!(
        default_frame.idempotency_key,
        Some(first_default.idempotency_key)
    );
    assert_eq!(
        default_nonce.correlation_id,
        *first_default.idempotency_key.correlation_id()
    );
    assert!(default_nonce.issued_at_unix_millis <= first_default.observed_at_unix_millis);
    assert!(first_default.observed_at_unix_millis < default_nonce.expires_at_unix_millis);
    assert_eq!(first_default.input_fingerprint, recomputed_fingerprint);
    assert_eq!(custom_frame.correlation_id, custom_correlation);
    assert_eq!(custom_frame.idempotency_key, Some(custom_key));
    assert_eq!(custom_nonce.correlation_id, custom_correlation);
    assert_eq!(custom_nonce.issued_at_unix_millis, 1_700_100_000_000);
    assert!(custom_nonce.issued_at_unix_millis <= custom_payload.observed_at_unix_millis);
    assert!(custom_payload.observed_at_unix_millis < custom_nonce.expires_at_unix_millis);
    assert!(!debug_text.contains("IPC_CONTROL_TOKEN_SECRET"));
    assert!(!debug_text.contains("IPC_PRESENCE_NONCE_SECRET"));
    assert!(debug_text.contains("ControlPrincipalTokenFile"));
    assert!(debug_text.contains("DaemonIssuedPendingNonce"));
} // ipc_input_and_payload_builders_align_defaults_and_redact_secret_and_nonce_debug

/// Covers: XA-02@v2, XA-09@v2
/// Contract: build_ipc_confirmed_presence_output and build_ipc_output default to an Outbound frame paired with Confirmed(presence_receipt with consent_trace_recorded == true, commit_receipt with OutputEmission), while honoring NotRequired and custom outbound frame overrides and preserving Clone, Eq, and Hash.
/// Arrange: default confirmed IpcOutput, a NotRequired read-only PackageResolve IpcOutput, and a default IpcConfirmedPresenceOutput.
/// Act: clone and hash outputs into a HashSet and decode the default outbound frame and presence receipt via decode_receipt.
/// Assert: clones equal their originals while confirmed and NotRequired outputs differ and deduplicate to two HashSet entries, default output decodes as Outbound IdentityCreate with Confirmed(confirmed_pair), consent_trace_recorded == true, and OutputEmission commit mode, and NotRequired override preserves IpcPresenceConfirmationOutcome::NotRequired.
#[test]
fn ipc_output_and_confirmed_presence_builders_distinguish_not_required_from_confirmed() {
    // Arrange
    let confirmed_pair =
        build_ipc_confirmed_presence_output(IpcConfirmedPresenceOutputOverrides::default());
    let confirmed_output = build_ipc_output(IpcOutputOverrides::default());
    let package_outbound_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Outbound,
        frame_bound: confirmed_output
            .outbound_frame
            .form_descriptor()
            .frame_bound(),
        authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        requires_idempotency_key: false,
    };
    let not_required_output = build_ipc_output(IpcOutputOverrides {
        outbound_frame: Some(build_ipc_frame_envelope_product(
            IpcFrameEnvelopeConstructorParamsOverrides {
                form_descriptor: Some(package_outbound_form),
                view: None,
            },
        )),
        presence_outcome: Some(IpcPresenceConfirmationOutcome::NotRequired),
    });

    // Act
    let cloned_confirmed = confirmed_output.clone();
    let cloned_not_required = not_required_output.clone();
    let unique_outputs: HashSet<IpcOutput> = HashSet::from([
        confirmed_output.clone(),
        cloned_confirmed.clone(),
        not_required_output.clone(),
        cloned_not_required.clone(),
    ]);
    let decoded_outbound = confirmed_output
        .outbound_frame
        .decode_receipt(build_ipc_frame_envelope_receipt_params(
            IpcFrameEnvelopeReceiptParamsOverrides {
                accepted_form: Some(confirmed_output.outbound_frame.form_descriptor()),
            },
        ))
        .expect("default outbound frame decodes cleanly");
    let decoded_receipt = confirmed_pair
        .presence_receipt
        .decode_receipt(build_ipc_presence_receipt_params(
            IpcPresenceReceiptParamsOverrides::default(),
        ))
        .expect("default presence receipt decodes cleanly");

    // Assert
    assert_eq!(cloned_confirmed, confirmed_output);
    assert_eq!(cloned_not_required, not_required_output);
    assert_ne!(confirmed_output, not_required_output);
    assert_eq!(unique_outputs.len(), 2);
    assert_eq!(decoded_outbound.direction, IpcFrameDirection::Outbound);
    assert_eq!(
        decoded_outbound.operation,
        IpcOperationIdentifier::IdentityCreate
    );
    assert!(decoded_receipt.consent_trace_recorded);
    assert_eq!(
        confirmed_pair.commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        confirmed_output.presence_outcome,
        IpcPresenceConfirmationOutcome::Confirmed(confirmed_pair)
    );
    assert_eq!(
        not_required_output.presence_outcome,
        IpcPresenceConfirmationOutcome::NotRequired
    );
} // ipc_output_and_confirmed_presence_builders_distinguish_not_required_from_confirmed
