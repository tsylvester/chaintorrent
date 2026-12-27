//! Reusable `test-support` builders, deterministic contract-scenario adapter constructors, and shrinking malformed-wire-frame generators for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, SecretFormDescriptor, SecretWrapper,
    SecretWrapperConstructorParams,
};
use entropy_port::call::{EntropyCallDeps, EntropyMemberMap};
use entropy_port::declaration::{
    EntropyDeclaration, EntropyDeclarationConstructorParams, EntropyDeclarationOrigin,
    EntropyEffectProfile, EntropyIdentifier, EntropyInnerSelections, EntropyOutputInheritance,
    EntropyPostAdmissionFailureCapability, EntropySlotRelation,
};
use entropy_port::port_substitute::{
    EntropyPortSubstitute, EntropyPortSubstituteConstructorParamsOverrides,
    EntropySubstituteInitialState, build_entropy_port_substitute_constructor_params,
};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcFrameBoundFormDescriptor,
    IpcFrameDirection, IpcOperationIdentifier, IpcPresenceConfirmationSurface,
    MIN_CONTROL_AUTH_TOKEN_BYTES, MIN_PRE_PARSE_FRAME_BYTES,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};

use crate::declaration::build_named_pipe_ipc_declaration_for_settings;
use crate::settings::{
    DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS, NamedPipeIpcSettings, NamedPipeIpcSettingsOverrides,
    build_named_pipe_ipc_settings,
};

use super::interface::{
    DecodeNamedPipeWireFrameDeps, DecodeNamedPipeWireFrameParams, EncodeNamedPipeWireFrameDeps,
    EncodeNamedPipeWireFrameParams, NamedPipeAdapterLedgerSnapshot, NamedPipeConsentTraceMode,
    NamedPipeConsentTraceRecord, NamedPipeContractScenario, NamedPipeControlAuthTokenMap,
    NamedPipeIpcAdapter, NamedPipeIpcAdapterConstructorParams, NamedPipePresenceNonceIssueParams,
    NamedPipeWireFrame, NamedPipeWireFrameConstructorParams,
};
pub use super::mock_generators::{
    MalformedNamedPipeWireFrameCase, arb_malformed_named_pipe_wire_frame_bytes,
    default_wire_frame_bound, generate_malformed_named_pipe_wire_frame_bytes,
    persisted_malformed_wire_frame_fixtures,
};

const DEFAULT_FINGERPRINT_KEY_BYTES: &[u8; 40] = b"chaintorrent-ipc-call-fingerprint-key-01";
const DEFAULT_TOKEN_BYTE_PATTERN: u8 = 0x5C_u8;

/// Builds a default static [`EntropyDeclaration`] for `EntropyIdentifier::Os` spanning `1..=4096`.
#[must_use]
pub fn default_os_entropy_declaration() -> EntropyDeclaration {
    EntropyDeclaration::try_new(EntropyDeclarationConstructorParams {
        identifier: EntropyIdentifier::Os,
        min_draw_byte_length: 1,
        max_draw_byte_length: 4096,
        slot_relation: EntropySlotRelation::RequestWidthMatchesPlanDrawWidth,
        output_inheritance: EntropyOutputInheritance::DrawWidthFromRequestAndPlanParams,
        inner_selections: EntropyInnerSelections::None,
        effect_profile: EntropyEffectProfile::NoIrreversibleEffect,
        post_admission_failure:
            EntropyPostAdmissionFailureCapability::MayFailPreEffectOrRefuseReceipt,
        origin: EntropyDeclarationOrigin::Static,
    })
    .expect("default OS EntropyDeclaration constructs")
}

/// Builds a default [`EntropyCallDeps`] wired with a seeded healthy [`EntropyPortSubstitute`] for `EntropyIdentifier::Os`.
#[must_use]
pub fn default_os_entropy_call_deps(seed: u64) -> EntropyCallDeps {
    let declaration = default_os_entropy_declaration();
    let substitute =
        EntropyPortSubstitute::try_new(build_entropy_port_substitute_constructor_params(
            EntropyPortSubstituteConstructorParamsOverrides {
                declaration: Some(declaration),
                handle_scope: None,
                initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed }),
            },
        ))
        .expect("seeded EntropyPortSubstitute constructs");
    let mut members = EntropyMemberMap::new();
    let _ = members.insert(EntropyIdentifier::Os, Arc::new(substitute));
    EntropyCallDeps { members }
}

/// Builds a default `VerificationSecret` `KMAC256` fingerprint digest key [`SecretWrapper`].
#[must_use]
pub fn default_fingerprint_digest_key() -> SecretWrapper {
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: DEFAULT_FINGERPRINT_KEY_BYTES.len(),
        },
        secret_bytes: DEFAULT_FINGERPRINT_KEY_BYTES.to_vec(),
    })
    .expect("default fingerprint digest key constructs")
}

/// Builds a default [`NamedPipeControlAuthTokenMap`] covering every `ControlPrincipalTokenFile` form declared by `settings`.
#[must_use]
pub fn default_control_auth_tokens_for_settings(
    settings: &NamedPipeIpcSettings,
) -> NamedPipeControlAuthTokenMap {
    let declaration = build_named_pipe_ipc_declaration_for_settings(settings);
    let mut tokens = NamedPipeControlAuthTokenMap::new();
    for principal_form in declaration.member_declaration().accepted_principal_forms() {
        if let IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
            token_secret_form,
            ..
        } = principal_form
        {
            let width = token_secret_form
                .declared_byte_length()
                .max(MIN_CONTROL_AUTH_TOKEN_BYTES);
            let wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: *token_secret_form,
                secret_bytes: vec![DEFAULT_TOKEN_BYTE_PATTERN; width],
            })
            .expect("default control auth token constructs");
            let _ = tokens.insert(*token_secret_form, wrapper);
        }
    }
    tokens
}

/// Optional field overrides for [`build_named_pipe_wire_frame_constructor_params`] and [`build_named_pipe_wire_frame`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamedPipeWireFrameConstructorParamsOverrides {
    /// Optional replacement frame direction (defaults to `Inbound`).
    pub direction: Option<IpcFrameDirection>,
    /// Optional replacement caller authority tier (defaults to `AnyLocalCaller`).
    pub authority_tier: Option<IpcCallerAuthorityTier>,
    /// Optional replacement operation identifier (defaults to `PackageResolve`).
    pub operation: Option<IpcOperationIdentifier>,
    /// Optional replacement correlation identifier (defaults to `[0x2A_u8; 32]`).
    pub correlation_id: Option<[u8; CORRELATION_ID_BYTE_LENGTH]>,
    /// Optional replacement `Option<Vec<u8>>` idempotency key bytes (defaults to `None`).
    pub idempotency_key_bytes: Option<Option<Vec<u8>>>,
    /// Optional replacement payload body (defaults to `b"pkg-resolve"`).
    pub payload_body: Option<Vec<u8>>,
}

/// Builds a valid [`NamedPipeWireFrameConstructorParams`] instance.
#[must_use]
pub fn build_named_pipe_wire_frame_constructor_params(
    overrides: NamedPipeWireFrameConstructorParamsOverrides,
) -> NamedPipeWireFrameConstructorParams {
    NamedPipeWireFrameConstructorParams {
        direction: overrides.direction.unwrap_or(IpcFrameDirection::Inbound),
        authority_tier: overrides
            .authority_tier
            .unwrap_or(IpcCallerAuthorityTier::AnyLocalCaller),
        operation: overrides
            .operation
            .unwrap_or(IpcOperationIdentifier::PackageResolve),
        correlation_id: overrides
            .correlation_id
            .unwrap_or([0x2A_u8; CORRELATION_ID_BYTE_LENGTH]),
        idempotency_key_bytes: overrides.idempotency_key_bytes.unwrap_or(None),
        payload_body: overrides
            .payload_body
            .unwrap_or_else(|| b"pkg-resolve".to_vec()),
    }
}

/// Builds a validated [`NamedPipeWireFrame`] via [`NamedPipeWireFrame::try_new`].
#[must_use]
pub fn build_named_pipe_wire_frame(
    overrides: NamedPipeWireFrameConstructorParamsOverrides,
) -> NamedPipeWireFrame {
    let params = build_named_pipe_wire_frame_constructor_params(overrides);
    NamedPipeWireFrame::try_new(params)
        .expect("built NamedPipeWireFrameConstructorParams satisfy NamedPipeWireFrame::try_new")
}

/// Optional field overrides for [`build_encode_named_pipe_wire_frame_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EncodeNamedPipeWireFrameParamsOverrides {
    /// Optional replacement pre-parse frame bound (defaults to `MIN_PRE_PARSE_FRAME_BYTES`).
    pub frame_bound: Option<IpcFrameBoundFormDescriptor>,
}

/// Builds a valid [`EncodeNamedPipeWireFrameDeps`] instance.
#[must_use]
pub const fn build_encode_named_pipe_wire_frame_deps() -> EncodeNamedPipeWireFrameDeps {
    EncodeNamedPipeWireFrameDeps {}
}

/// Builds a valid [`EncodeNamedPipeWireFrameParams`] instance.
#[must_use]
pub fn build_encode_named_pipe_wire_frame_params(
    overrides: EncodeNamedPipeWireFrameParamsOverrides,
) -> EncodeNamedPipeWireFrameParams {
    EncodeNamedPipeWireFrameParams {
        frame_bound: overrides.frame_bound.unwrap_or(
            IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
                max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
                max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
                max_inbound_queue_depth: 16,
            },
        ),
    }
}

/// Optional field overrides for [`build_decode_named_pipe_wire_frame_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodeNamedPipeWireFrameParamsOverrides {
    /// Optional replacement expected frame direction (defaults to `Inbound`).
    pub direction: Option<IpcFrameDirection>,
    /// Optional replacement pre-parse frame bound (defaults to `MIN_PRE_PARSE_FRAME_BYTES`).
    pub frame_bound: Option<IpcFrameBoundFormDescriptor>,
}

/// Builds a valid [`DecodeNamedPipeWireFrameDeps`] instance.
#[must_use]
pub const fn build_decode_named_pipe_wire_frame_deps() -> DecodeNamedPipeWireFrameDeps {
    DecodeNamedPipeWireFrameDeps {}
}

/// Builds a valid [`DecodeNamedPipeWireFrameParams`] instance.
#[must_use]
pub fn build_decode_named_pipe_wire_frame_params(
    overrides: DecodeNamedPipeWireFrameParamsOverrides,
) -> DecodeNamedPipeWireFrameParams {
    DecodeNamedPipeWireFrameParams {
        direction: overrides.direction.unwrap_or(IpcFrameDirection::Inbound),
        frame_bound: overrides.frame_bound.unwrap_or(
            IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
                max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
                max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
                max_inbound_queue_depth: 16,
            },
        ),
    }
}

/// Optional field overrides for [`build_named_pipe_presence_nonce_issue_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamedPipePresenceNonceIssueParamsOverrides {
    /// Optional replacement presence-required IPC operation (defaults to `IdentityCreate`).
    pub operation: Option<IpcOperationIdentifier>,
    /// Optional replacement correlation identifier (defaults to `[0x31_u8; 32]`).
    pub correlation_id: Option<[u8; CORRELATION_ID_BYTE_LENGTH]>,
    /// Optional replacement installing control principal (defaults to `EvmBytes20` `[0x44_u8; 20]`).
    pub principal: Option<PrincipalId>,
    /// Optional replacement confirmation surface (defaults to `DaemonDesktopDialog`).
    pub allowed_surface: Option<IpcPresenceConfirmationSurface>,
    /// Optional replacement stage idempotency key.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement issue timestamp in Unix millis (defaults to `1_700_000_000_000`).
    pub issued_at_unix_millis: Option<u64>,
    /// Optional replacement TTL in millis (defaults to `DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS`).
    pub ttl_millis: Option<u64>,
}

/// Builds a valid [`NamedPipePresenceNonceIssueParams`] instance.
#[must_use]
pub fn build_named_pipe_presence_nonce_issue_params(
    overrides: NamedPipePresenceNonceIssueParamsOverrides,
) -> NamedPipePresenceNonceIssueParams {
    let correlation_id = overrides
        .correlation_id
        .unwrap_or([0x31_u8; CORRELATION_ID_BYTE_LENGTH]);
    let issued_at_unix_millis = overrides.issued_at_unix_millis.unwrap_or(1_700_000_000_000);
    let principal = overrides.principal.unwrap_or_else(|| {
        PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
            }),
        })
        .expect("default EVM PrincipalId constructs")
    });
    let idempotency_key = overrides.idempotency_key.unwrap_or_else(|| {
        StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind: IdempotencyScopeKind::StageExecution,
            correlation_id,
            stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            issued_at_unix_millis,
        })
        .expect("default StageIdempotencyKey constructs")
    });
    NamedPipePresenceNonceIssueParams {
        operation: overrides
            .operation
            .unwrap_or(IpcOperationIdentifier::IdentityCreate),
        correlation_id,
        principal,
        allowed_surface: overrides
            .allowed_surface
            .unwrap_or(IpcPresenceConfirmationSurface::DaemonDesktopDialog),
        idempotency_key,
        issued_at_unix_millis,
        ttl_millis: overrides
            .ttl_millis
            .unwrap_or(DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS),
    }
}

/// Optional field overrides for [`build_named_pipe_consent_trace_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamedPipeConsentTraceRecordOverrides {
    /// Optional replacement IPC operation (defaults to `IdentityCreate`).
    pub operation: Option<IpcOperationIdentifier>,
    /// Optional replacement correlation identifier (defaults to `[0x31_u8; 32]`).
    pub correlation_id: Option<[u8; CORRELATION_ID_BYTE_LENGTH]>,
    /// Optional replacement installing control principal.
    pub principal: Option<PrincipalId>,
    /// Optional replacement consent-trace mode.
    pub mode: Option<NamedPipeConsentTraceMode>,
    /// Optional replacement timestamp in Unix millis (defaults to `1_700_000_005_000`).
    pub recorded_at_unix_millis: Option<u64>,
    /// Optional replacement confirmation flag (defaults to `true`).
    pub confirmed: Option<bool>,
}

/// Builds a valid [`NamedPipeConsentTraceRecord`] instance.
#[must_use]
pub fn build_named_pipe_consent_trace_record(
    overrides: NamedPipeConsentTraceRecordOverrides,
) -> NamedPipeConsentTraceRecord {
    let principal = overrides.principal.unwrap_or_else(|| {
        PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
            }),
        })
        .expect("default EVM PrincipalId constructs")
    });
    NamedPipeConsentTraceRecord {
        operation: overrides
            .operation
            .unwrap_or(IpcOperationIdentifier::IdentityCreate),
        correlation_id: overrides
            .correlation_id
            .unwrap_or([0x31_u8; CORRELATION_ID_BYTE_LENGTH]),
        principal,
        mode: overrides
            .mode
            .unwrap_or(NamedPipeConsentTraceMode::InteractiveLocalPresence {
                confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
                nonce_digest: KeyedDigest {
                    bytes: [0x7C_u8; KEYED_DIGEST_BYTE_LENGTH],
                },
            }),
        recorded_at_unix_millis: overrides
            .recorded_at_unix_millis
            .unwrap_or(1_700_000_005_000),
        confirmed: overrides.confirmed.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_named_pipe_adapter_ledger_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamedPipeAdapterLedgerSnapshotOverrides {
    /// Optional replacement pending nonce count (defaults to `0`).
    pub pending_presence_nonce_count: Option<usize>,
    /// Optional replacement consumed nonce digest set (defaults to empty).
    pub consumed_presence_nonce_digests: Option<BTreeSet<KeyedDigest>>,
    /// Optional replacement recorded consent traces (defaults to empty).
    pub recorded_consent_traces: Option<Vec<NamedPipeConsentTraceRecord>>,
    /// Optional replacement completed call count (defaults to `0`).
    pub completed_call_count: Option<u64>,
}

/// Builds a valid [`NamedPipeAdapterLedgerSnapshot`] instance.
#[must_use]
pub fn build_named_pipe_adapter_ledger_snapshot(
    overrides: NamedPipeAdapterLedgerSnapshotOverrides,
) -> NamedPipeAdapterLedgerSnapshot {
    NamedPipeAdapterLedgerSnapshot {
        pending_presence_nonce_count: overrides.pending_presence_nonce_count.unwrap_or(0),
        consumed_presence_nonce_digests: overrides
            .consumed_presence_nonce_digests
            .unwrap_or_default(),
        recorded_consent_traces: overrides.recorded_consent_traces.unwrap_or_default(),
        completed_call_count: overrides.completed_call_count.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_named_pipe_ipc_adapter_constructor_params`].
#[derive(Default)]
pub struct NamedPipeIpcAdapterConstructorParamsOverrides {
    /// Optional replacement admitted settings (defaults to `ControlPrincipalWithLocalPresence` v1 settings).
    pub settings: Option<NamedPipeIpcSettings>,
    /// Optional replacement `Option<EntropyCallDeps>` (defaults according to settings tier).
    pub entropy_deps: Option<Option<EntropyCallDeps>>,
    /// Optional replacement `Option<EntropyDeclaration>` (defaults according to settings tier).
    pub entropy_declaration: Option<Option<EntropyDeclaration>>,
    /// Optional replacement control auth token map (defaults from settings).
    pub control_auth_tokens: Option<NamedPipeControlAuthTokenMap>,
    /// Optional replacement `KMAC256` fingerprint digest key.
    pub fingerprint_digest_key: Option<SecretWrapper>,
    /// Optional replacement response payload body (defaults to `b"named-pipe-ok"`).
    pub response_payload_body: Option<Vec<u8>>,
}

/// Builds a valid [`NamedPipeIpcAdapterConstructorParams`] instance wired consistently with `settings`.
#[must_use]
pub fn build_named_pipe_ipc_adapter_constructor_params(
    overrides: NamedPipeIpcAdapterConstructorParamsOverrides,
) -> NamedPipeIpcAdapterConstructorParams {
    let settings = overrides
        .settings
        .unwrap_or_else(|| build_named_pipe_ipc_settings(NamedPipeIpcSettingsOverrides::default()));
    let requires_entropy = settings.max_caller_authority_tier()
        == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence;
    let entropy_deps = overrides.entropy_deps.unwrap_or_else(|| {
        if requires_entropy {
            Some(default_os_entropy_call_deps(0x919E_0001_u64))
        } else {
            None
        }
    });
    let entropy_declaration = overrides.entropy_declaration.unwrap_or_else(|| {
        if requires_entropy {
            Some(default_os_entropy_declaration())
        } else {
            None
        }
    });
    let control_auth_tokens = overrides
        .control_auth_tokens
        .unwrap_or_else(|| default_control_auth_tokens_for_settings(&settings));
    let fingerprint_digest_key = overrides
        .fingerprint_digest_key
        .unwrap_or_else(default_fingerprint_digest_key);
    let response_payload_body = overrides
        .response_payload_body
        .unwrap_or_else(|| b"named-pipe-ok".to_vec());

    NamedPipeIpcAdapterConstructorParams {
        settings,
        entropy_deps,
        entropy_declaration,
        control_auth_tokens,
        fingerprint_digest_key,
        response_payload_body,
    }
}

/// Builds a validated [`NamedPipeIpcAdapter`] via [`NamedPipeIpcAdapter::try_new`].
#[must_use]
pub fn build_named_pipe_ipc_adapter(
    overrides: NamedPipeIpcAdapterConstructorParamsOverrides,
) -> NamedPipeIpcAdapter {
    let params = build_named_pipe_ipc_adapter_constructor_params(overrides);
    NamedPipeIpcAdapter::try_new(params)
        .expect("built NamedPipeIpcAdapterConstructorParams satisfy NamedPipeIpcAdapter::try_new")
}

/// Builds a validated [`NamedPipeIpcAdapter`] configured for a deterministic [`NamedPipeContractScenario`].
#[must_use]
pub fn build_named_pipe_ipc_adapter_for_scenario(
    overrides: NamedPipeIpcAdapterConstructorParamsOverrides,
    scenario: NamedPipeContractScenario,
) -> NamedPipeIpcAdapter {
    let params = build_named_pipe_ipc_adapter_constructor_params(overrides);
    NamedPipeIpcAdapter::try_new_for_contract_scenario(params, scenario)
        .expect("built NamedPipeIpcAdapterConstructorParams satisfy try_new_for_contract_scenario")
}

/// Builds an empty [`NamedPipeControlAuthTokenMap`] helper for explicit test fixtures.
#[must_use]
pub const fn empty_control_auth_tokens() -> NamedPipeControlAuthTokenMap {
    BTreeMap::new()
}
