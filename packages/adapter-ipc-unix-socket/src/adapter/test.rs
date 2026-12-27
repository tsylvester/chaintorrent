//! Shared test helpers and closed-set identifier tests for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use entropy_port::call::{EntropyCallDeps, EntropyMemberMap};
use entropy_port::declaration::{
    EntropyDeclarationConstructorParamsOverrides, EntropyIdentifier, build_entropy_declaration,
};
use entropy_port::port_substitute::{
    EntropyPortSubstitute, EntropyPortSubstituteConstructorParamsOverrides,
    EntropySubstituteInitialState, build_entropy_port_substitute_constructor_params,
};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParams,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct, IpcControlPrincipalView,
    IpcFrameDirection, IpcFrameEnvelopeConstructorParams, IpcFrameEnvelopeFormDescriptor,
    IpcFrameEnvelopeProduct, IpcFrameEnvelopeView, IpcFrameFingerprintParams,
    IpcOperationIdentifier, IpcPresenceConfirmationSurface, IpcPrincipalAuthMechanism,
    IpcProductKeyedDigestParams, MIN_CONTROL_AUTH_TOKEN_BYTES, PresenceNonceKeyedDigestParams,
    SingleUsePresenceNonce,
};
use ipc_port::port::{
    IpcControlPrincipalBinding, IpcInput, IpcPortAuthorityBinding, IpcPortParams, IpcPortPayload,
    IpcPresenceEscalationBinding,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};

use crate::declaration::{
    UnixSocketIpcDeclarationBundle, UnixSocketIpcDeclarationPayloadOverrides,
    build_unix_socket_ipc_declaration_bundle,
};
use crate::settings::{
    UnixSocketIpcSettings, UnixSocketIpcSettingsConstructorParamsOverrides,
    build_unix_socket_ipc_settings,
};

use super::{
    SharedUnixSocketPresencePrompt, SharedUnixSocketTransport, TestUnixSocketPresencePrompt,
    TestUnixSocketTransport, UnixSocketIpcAdapter, UnixSocketIpcAdapterConstructorParams,
    UnixSocketPromptDecision, UnixSocketTransportMode,
};

pub(super) const TEST_DIGEST_KEY_BYTES: &[u8] = b"TEST_UNIX_SOCKET_DIGEST_KEY_32B!";
pub(super) const TEST_CONTROL_TOKEN_BYTES: &[u8] = b"TEST_CONTROL_AUTH_TOKEN_32_BYTES";
pub(super) const TEST_OBSERVED_UNIX_MILLIS: u64 = 1_700_000_010_000_u64;

pub(super) fn run_async<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("tokio current_thread runtime")
        .block_on(future)
}

pub(super) fn run_async_paused<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("tokio paused current_thread runtime")
        .block_on(future)
}

pub(super) fn make_digest_key() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: TEST_DIGEST_KEY_BYTES.len(),
        }),
        secret_bytes: Some(TEST_DIGEST_KEY_BYTES.to_vec()),
    })
}

pub(super) fn make_control_token_map() -> BTreeMap<SecretFormDescriptor, SecretWrapper> {
    let form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
    };
    let token = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(form),
        secret_bytes: Some(TEST_CONTROL_TOKEN_BYTES.to_vec()),
    });
    BTreeMap::from([(form, token)])
}

pub(super) fn make_installing_principal(byte: u8) -> PrincipalId {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [byte; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("valid EvmBytes20 principal")
}

pub(super) fn make_entropy_deps(initial_state: EntropySubstituteInitialState) -> EntropyCallDeps {
    let decl = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());
    let sub = EntropyPortSubstitute::try_new(build_entropy_port_substitute_constructor_params(
        EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(decl),
            initial_state: Some(initial_state),
            ..Default::default()
        },
    ))
    .expect("valid entropy substitute");
    let mut members = EntropyMemberMap::new();
    members.insert(EntropyIdentifier::Os, Arc::new(sub));
    EntropyCallDeps { members }
}

pub(super) fn make_settings_and_bundle(
    overrides: UnixSocketIpcSettingsConstructorParamsOverrides,
) -> (UnixSocketIpcSettings, UnixSocketIpcDeclarationBundle) {
    let settings = build_unix_socket_ipc_settings(overrides);
    let needs_entropy = settings.max_caller_authority_tier()
        == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence;
    let inner_entropy_declaration = if needs_entropy {
        Some(Some(build_entropy_declaration(
            EntropyDeclarationConstructorParamsOverrides::default(),
        )))
    } else {
        Some(None)
    };
    let bundle =
        build_unix_socket_ipc_declaration_bundle(UnixSocketIpcDeclarationPayloadOverrides {
            settings: Some(settings.clone()),
            inner_entropy_declaration,
        });
    (settings, bundle)
}

pub(super) fn make_adapter_with(
    settings: UnixSocketIpcSettings,
    bundle: UnixSocketIpcDeclarationBundle,
    prompt: Option<SharedUnixSocketPresencePrompt>,
    transport: SharedUnixSocketTransport,
    entropy_state: Option<EntropySubstituteInitialState>,
) -> UnixSocketIpcAdapter {
    let tokens =
        if settings.control_auth_mechanism() == IpcPrincipalAuthMechanism::UserOnlyTokenFile {
            make_control_token_map()
        } else {
            BTreeMap::new()
        };
    let entropy_deps = entropy_state.map(make_entropy_deps);
    UnixSocketIpcAdapter::try_new(UnixSocketIpcAdapterConstructorParams {
        settings,
        declaration_bundle: bundle,
        fingerprint_digest_key: make_digest_key(),
        control_auth_tokens: tokens,
        entropy_deps,
        presence_prompt: prompt,
        transport,
    })
    .expect("valid UnixSocketIpcAdapter")
}

pub(super) fn make_default_presence_adapter(
    prompt: SharedUnixSocketPresencePrompt,
    transport: SharedUnixSocketTransport,
) -> UnixSocketIpcAdapter {
    let (settings, bundle) =
        make_settings_and_bundle(UnixSocketIpcSettingsConstructorParamsOverrides::default());
    make_adapter_with(
        settings,
        bundle,
        Some(prompt),
        transport,
        Some(EntropySubstituteInitialState::SeededHealthy { seed: 42 }),
    )
}

pub(super) fn make_port_params_for(
    bundle: &UnixSocketIpcDeclarationBundle,
    installing_principal: PrincipalId,
) -> IpcPortParams {
    let decl = bundle.member_declaration();
    let plan_params = bundle.plan_parameters().clone();
    let frame_bound = plan_params.frame_bound();
    let tier = plan_params.max_caller_authority_tier();
    let control_binding = IpcControlPrincipalBinding {
        installing_principal,
        accepted_principal_forms: decl.accepted_principal_forms().clone(),
        expected_token_secret_form: bundle.control_auth_token_secret_form(),
    };
    let authority_binding = match tier {
        IpcCallerAuthorityTier::AnyLocalCaller => IpcPortAuthorityBinding::PackageCallerOnly,
        IpcCallerAuthorityTier::ControlPrincipal => {
            IpcPortAuthorityBinding::ControlPrincipalOnly(control_binding)
        }
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence => {
            IpcPortAuthorityBinding::ControlPrincipalWithPresence(IpcPresenceEscalationBinding {
                control_binding,
                accepted_presence_nonce_forms: decl.accepted_presence_nonce_forms().clone(),
                emitted_presence_receipt_forms: decl.accepted_presence_receipt_forms().clone(),
            })
        }
    };
    let accepted_inbound_frame_forms = decl
        .emitted_outbound_frame_forms()
        .iter()
        .map(
            |form| IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                direction: IpcFrameDirection::Inbound,
                frame_bound,
                authority_tier: form.authority_tier(),
                requires_idempotency_key: form.requires_idempotency_key(),
            },
        )
        .collect();
    IpcPortParams {
        plan_params,
        authority_binding,
        accepted_inbound_frame_forms,
        emitted_outbound_frame_forms: decl.emitted_outbound_frame_forms().clone(),
    }
}

pub(super) fn make_invoke_payload(
    bundle: &UnixSocketIpcDeclarationBundle,
    operation: IpcOperationIdentifier,
    correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    caller_principal: IpcControlPrincipalProduct,
    presence_nonce: Option<SingleUsePresenceNonce>,
    observed_at_unix_millis: u64,
    payload_body: Vec<u8>,
) -> IpcPortPayload {
    let idempotency_key: StageIdempotencyKey =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some(correlation_id),
            issued_at_unix_millis: Some(1_700_000_000_000_u64),
            ..Default::default()
        });
    let frame_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: bundle.plan_parameters().frame_bound(),
        authority_tier: operation.required_authority_tier(),
        requires_idempotency_key: operation.is_mutating(),
    };
    let inbound_frame = IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
        form_descriptor: frame_form,
        view: IpcFrameEnvelopeView {
            direction: IpcFrameDirection::Inbound,
            operation,
            correlation_id,
            idempotency_key: operation.is_mutating().then_some(idempotency_key),
            payload_body,
        },
    })
    .expect("valid inbound frame");
    let digest_key_wrapper = make_digest_key();
    let digest_key = digest_key_wrapper.expose_secret_bytes();
    let principal_digest = caller_principal
        .keyed_digest(IpcProductKeyedDigestParams {
            secret: &digest_key_wrapper,
            digest_key,
            context: &[],
        })
        .expect("principal keyed digest");
    let mut secret_digests = vec![principal_digest];
    if let Some(ref nonce) = presence_nonce {
        let nonce_digest = nonce
            .keyed_digest(PresenceNonceKeyedDigestParams {
                digest_key,
                context: &[],
            })
            .expect("nonce keyed digest");
        secret_digests.push(nonce_digest);
    }
    let input_fingerprint = inbound_frame
        .input_fingerprint(IpcFrameFingerprintParams {
            digest_key,
            secret_digests: &secret_digests,
        })
        .expect("valid input fingerprint");
    IpcPortPayload {
        idempotency_key,
        input_fingerprint,
        observed_at_unix_millis,
        input: IpcInput {
            inbound_frame,
            caller_principal,
            presence_nonce,
        },
    }
}

pub(super) fn make_peer_creds_principal(
    principal: PrincipalId,
    tier: IpcCallerAuthorityTier,
    allows_escalation: bool,
) -> IpcControlPrincipalProduct {
    IpcControlPrincipalProduct::try_new(IpcControlPrincipalConstructorParams {
        form_descriptor: IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
            principal_form: principal.form_descriptor(),
            allows_local_presence_escalation: allows_escalation,
        },
        view: IpcControlPrincipalView {
            authority_tier: tier,
            auth_mechanism: IpcPrincipalAuthMechanism::OsPeerCredentials,
            principal: Some(principal),
            auth_token: None,
        },
    })
    .expect("valid peer creds principal")
}

pub(super) fn make_token_file_principal(
    principal: PrincipalId,
    tier: IpcCallerAuthorityTier,
    allows_escalation: bool,
    token_bytes: &[u8],
) -> IpcControlPrincipalProduct {
    let token_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: token_bytes.len(),
    };
    let token = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(token_form),
        secret_bytes: Some(token_bytes.to_vec()),
    });
    IpcControlPrincipalProduct::try_new(IpcControlPrincipalConstructorParams {
        form_descriptor: IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
            principal_form: principal.form_descriptor(),
            token_secret_form: token_form,
            allows_local_presence_escalation: allows_escalation,
        },
        view: IpcControlPrincipalView {
            authority_tier: tier,
            auth_mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
            principal: Some(principal),
            auth_token: Some(token),
        },
    })
    .expect("valid token file principal")
}

// Covers: XA-01@v2, XA-02@v2, RO-04, BRANCH-ADAPTER-CLOSED-SET-ORDER-AND-NAME
// Contract: UnixSocketPromptDecision and UnixSocketTransportMode order ALL in strictly ascending Ord order and emit canonical snake-case name()/Display spellings.
// Arrange: reversed slices of UnixSocketPromptDecision::ALL and UnixSocketTransportMode::ALL.
// Act: collect into BTreeSet and inspect name() and Display formatting across every variant.
// Assert: BTreeSet order matches ALL identically and name()/Display equal exact canonical spellings.
#[test]
fn closed_set_identifiers_match_all_order_and_canonical_names() {
    // Arrange
    let mut reversed_decisions = UnixSocketPromptDecision::ALL.to_vec();
    reversed_decisions.reverse();
    let mut reversed_modes = UnixSocketTransportMode::ALL.to_vec();
    reversed_modes.reverse();

    // Act
    let ordered_decisions: Vec<UnixSocketPromptDecision> = BTreeSet::from_iter(reversed_decisions)
        .into_iter()
        .collect();
    let ordered_modes: Vec<UnixSocketTransportMode> =
        BTreeSet::from_iter(reversed_modes).into_iter().collect();
    let decision_names: Vec<&'static str> = ordered_decisions.iter().map(|d| d.name()).collect();
    let decision_displays: Vec<String> =
        ordered_decisions.iter().map(ToString::to_string).collect();
    let mode_names: Vec<&'static str> = ordered_modes.iter().map(|m| m.name()).collect();
    let mode_displays: Vec<String> = ordered_modes.iter().map(ToString::to_string).collect();

    // Assert
    assert_eq!(ordered_decisions, UnixSocketPromptDecision::ALL);
    assert_eq!(decision_names, vec!["approved", "declined"]);
    assert_eq!(decision_displays, decision_names);
    assert_eq!(ordered_modes, UnixSocketTransportMode::ALL);
    assert_eq!(
        mode_names,
        vec!["private_unix_domain_socket", "injected_local_exchange"]
    );
    assert_eq!(mode_displays, mode_names);
}

// Covers: XA-01@v2, XA-02@v2, RO-04, BRANCH-ADAPTER-TRY-NEW-VALID-SNAPSHOT-AND-DEBUG
// Contract: Default test harnesses and adapter construction succeed cleanly with expected surface defaults.
// Arrange: approved prompt harness and echoing transport harness.
// Act: construct default presence adapter and read transport_mode and snapshot.
// Assert: transport_mode is InjectedLocalExchange and snapshot starts with zeroed counters.
#[test]
fn default_adapter_harness_initializes_clean_snapshot() {
    // Arrange
    let prompt = Arc::new(TestUnixSocketPresencePrompt::approved());
    let transport = Arc::new(TestUnixSocketTransport::echo_ok(b"ready".to_vec()));

    // Act
    let adapter = make_default_presence_adapter(prompt, transport);
    let snapshot = adapter.snapshot().expect("snapshot");

    // Assert
    assert_eq!(
        adapter.transport_mode(),
        UnixSocketTransportMode::InjectedLocalExchange
    );
    assert_eq!(snapshot.completed_call_count, 0);
    assert_eq!(snapshot.active_connections, 0);
    assert_eq!(snapshot.inbound_queue_depth, 0);
    assert!(
        adapter
            .settings()
            .required_presence_surfaces()
            .contains(&IpcPresenceConfirmationSurface::DaemonDesktopDialog)
    );
}
