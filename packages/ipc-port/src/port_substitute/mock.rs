//! Reusable `test-support` owned-object `Overrides` and `build_*` builders plus [`mock_run_ipc_port_contract`] for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Formatter};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH;
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, SecretFormDescriptor, SecretWrapper,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParamsOverrides, build_principal_id,
};

use crate::call::{
    IpcCallDeps, IpcConsumerContractReport, IpcConsumerContractReportOverrides,
    IpcContractFixturePayload, IpcContractFixturePayloadOverrides, IpcContractRunnerParams,
    IpcPortMemberMap, IpcProducerContractReport, IpcProducerContractReportOverrides, SharedIpcPort,
    build_ipc_consumer_contract_report, build_ipc_contract_fixture_payload,
    build_ipc_producer_contract_report,
};
use crate::declaration::{
    IpcControlPrincipalFormDescriptor, IpcIdentifier, IpcMemberDeclaration,
    IpcMemberDeclarationConstructorParamsOverrides, IpcOperationIdentifier,
    IpcPresenceConfirmationSurface, build_ipc_member_declaration,
};

use super::interface::{
    IpcConsentTraceMode, IpcConsentTraceRecord, IpcPortContractDeps, IpcPortContractFuture,
    IpcPortContractReport, IpcPortSubstitute, IpcPortSubstituteConstructorParams,
    IpcSubstituteFaultStage, IpcSubstituteLedgerSnapshot, IpcSubstituteServiceState,
    IpcSubstituteTransportError,
};

const DEFAULT_CONSENT_TRACE_CORRELATION_BYTE: u8 = 0x31_u8;
const DEFAULT_CONSENT_TRACE_NONCE_DIGEST_BYTE: u8 = 0x7C_u8;
const DEFAULT_CONSENT_TRACE_RECORDED_AT_MILLIS: u64 = 1_700_000_005_000_u64;
const DEFAULT_RESPONSE_PAYLOAD_BODY: &[u8] = b"ipc-substitute-ok";
const DEFAULT_SUPPLEMENTAL_TOKEN_BYTE: u8 = 0xA4_u8;

/// Optional field overrides for [`build_ipc_substitute_transport_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcSubstituteTransportErrorOverrides {
    /// Optional replacement closed [`IpcIdentifier`].
    pub member_id: Option<IpcIdentifier>,
    /// Optional replacement closed [`IpcSubstituteFaultStage`].
    pub fault_stage: Option<IpcSubstituteFaultStage>,
}

/// Builds a valid [`IpcSubstituteTransportError`] defaulting to `UnixSocket` and `PreEffect`.
#[must_use]
pub fn build_ipc_substitute_transport_error(
    overrides: IpcSubstituteTransportErrorOverrides,
) -> IpcSubstituteTransportError {
    IpcSubstituteTransportError {
        member_id: overrides.member_id.unwrap_or(IpcIdentifier::UnixSocket),
        fault_stage: overrides
            .fault_stage
            .unwrap_or(IpcSubstituteFaultStage::PreEffect),
    }
}

/// Optional field overrides for [`build_ipc_consent_trace_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcConsentTraceRecordOverrides {
    /// Optional replacement [`IpcOperationIdentifier`].
    pub operation: Option<IpcOperationIdentifier>,
    /// Optional replacement `32`-byte correlation identifier.
    pub correlation_id: Option<[u8; CORRELATION_ID_BYTE_LENGTH]>,
    /// Optional replacement confirmed control [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement closed [`IpcConsentTraceMode`].
    pub mode: Option<IpcConsentTraceMode>,
    /// Optional replacement Unix timestamp in milliseconds.
    pub recorded_at_unix_millis: Option<u64>,
    /// Optional replacement confirmation boolean flag.
    pub confirmed: Option<bool>,
}

/// Builds a valid [`IpcConsentTraceRecord`] defaulting to a confirmed interactive `IdentityCreate` entry on `DaemonDesktopDialog`.
#[must_use]
pub fn build_ipc_consent_trace_record(
    overrides: IpcConsentTraceRecordOverrides,
) -> IpcConsentTraceRecord {
    IpcConsentTraceRecord {
        operation: overrides
            .operation
            .unwrap_or(IpcOperationIdentifier::IdentityCreate),
        correlation_id: overrides
            .correlation_id
            .unwrap_or([DEFAULT_CONSENT_TRACE_CORRELATION_BYTE; CORRELATION_ID_BYTE_LENGTH]),
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        mode: overrides
            .mode
            .unwrap_or(IpcConsentTraceMode::InteractiveLocalPresence {
                confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
                nonce_digest: KeyedDigest {
                    bytes: [DEFAULT_CONSENT_TRACE_NONCE_DIGEST_BYTE; KEYED_DIGEST_BYTE_LENGTH],
                },
            }),
        recorded_at_unix_millis: overrides
            .recorded_at_unix_millis
            .unwrap_or(DEFAULT_CONSENT_TRACE_RECORDED_AT_MILLIS),
        confirmed: overrides.confirmed.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_ipc_substitute_ledger_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpcSubstituteLedgerSnapshotOverrides {
    /// Optional replacement set of consumed presence-nonce digests.
    pub consumed_presence_nonce_digests: Option<BTreeSet<KeyedDigest>>,
    /// Optional replacement chronological `consent_trace` vector.
    pub recorded_consent_traces: Option<Vec<IpcConsentTraceRecord>>,
    /// Optional replacement completed-call counter.
    pub completed_call_count: Option<u64>,
}

/// Builds a valid [`IpcSubstituteLedgerSnapshot`] defaulting to empty ledger state with zero completed calls.
#[must_use]
pub fn build_ipc_substitute_ledger_snapshot(
    overrides: IpcSubstituteLedgerSnapshotOverrides,
) -> IpcSubstituteLedgerSnapshot {
    IpcSubstituteLedgerSnapshot {
        consumed_presence_nonce_digests: overrides
            .consumed_presence_nonce_digests
            .unwrap_or_default(),
        recorded_consent_traces: overrides.recorded_consent_traces.unwrap_or_default(),
        completed_call_count: overrides.completed_call_count.unwrap_or(0_u64),
    }
}

/// Optional field overrides for [`build_ipc_port_substitute_constructor_params`] and [`build_ipc_port_substitute`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct IpcPortSubstituteConstructorParamsOverrides {
    /// Optional replacement validated [`IpcMemberDeclaration`].
    pub declaration: Option<IpcMemberDeclaration>,
    /// Optional replacement explicit [`IpcSubstituteServiceState`].
    pub service_state: Option<IpcSubstituteServiceState>,
    /// Optional replacement control auth token map.
    pub control_auth_tokens: Option<BTreeMap<SecretFormDescriptor, SecretWrapper>>,
    /// Optional replacement `VerificationSecret` `KMAC256` fingerprint digest key.
    pub fingerprint_digest_key: Option<SecretWrapper>,
    /// Optional replacement outbound response payload body bytes.
    pub response_payload_body: Option<Vec<u8>>,
    /// Optional replacement pre-seeded consumed presence-nonce digest set.
    pub initial_consumed_nonce_digests: Option<BTreeSet<KeyedDigest>>,
}

impl Debug for IpcPortSubstituteConstructorParamsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let token_forms: Option<Vec<SecretFormDescriptor>> = self
            .control_auth_tokens
            .as_ref()
            .map(|tokens| tokens.keys().copied().collect());
        let digest_key_form = self
            .fingerprint_digest_key
            .as_ref()
            .map(SecretWrapper::form_descriptor);
        f.debug_struct("IpcPortSubstituteConstructorParamsOverrides")
            .field(
                "member_id",
                &self
                    .declaration
                    .as_ref()
                    .map(IpcMemberDeclaration::member_id),
            )
            .field("service_state", &self.service_state)
            .field("control_auth_token_forms", &token_forms)
            .field("fingerprint_digest_key_form", &digest_key_form)
            .field(
                "response_payload_body_len",
                &self.response_payload_body.as_ref().map(Vec::len),
            )
            .field(
                "initial_consumed_nonce_digest_count",
                &self
                    .initial_consumed_nonce_digests
                    .as_ref()
                    .map(BTreeSet::len),
            )
            .finish()
    }
}

/// Builds valid [`IpcPortSubstituteConstructorParams`] aligned with [`build_ipc_contract_fixture_payload`] defaults.
#[must_use]
pub fn build_ipc_port_substitute_constructor_params(
    overrides: IpcPortSubstituteConstructorParamsOverrides,
) -> IpcPortSubstituteConstructorParams {
    let default_fixture =
        build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides::default())
    });
    let control_auth_tokens = overrides.control_auth_tokens.unwrap_or_else(|| {
        let mut tokens = default_fixture.control_auth_tokens;
        for &principal_form in declaration.accepted_principal_forms() {
            if let IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
                token_secret_form,
                ..
            } = principal_form
            {
                let _ = tokens.entry(token_secret_form).or_insert_with(|| {
                    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(token_secret_form),
                        secret_bytes: Some(vec![
                            DEFAULT_SUPPLEMENTAL_TOKEN_BYTE;
                            token_secret_form.declared_byte_length()
                        ]),
                    })
                });
            }
        }
        tokens
    });

    IpcPortSubstituteConstructorParams {
        declaration,
        service_state: overrides
            .service_state
            .unwrap_or(IpcSubstituteServiceState::Normal),
        control_auth_tokens,
        fingerprint_digest_key: overrides
            .fingerprint_digest_key
            .unwrap_or(default_fixture.fingerprint_digest_key),
        response_payload_body: overrides
            .response_payload_body
            .unwrap_or_else(|| DEFAULT_RESPONSE_PAYLOAD_BODY.to_vec()),
        initial_consumed_nonce_digests: overrides
            .initial_consumed_nonce_digests
            .unwrap_or_default(),
    }
}

/// Builds a real validated [`IpcPortSubstitute`] via [`IpcPortSubstitute::try_new`].
#[must_use]
pub fn build_ipc_port_substitute(
    overrides: IpcPortSubstituteConstructorParamsOverrides,
) -> IpcPortSubstitute {
    IpcPortSubstitute::try_new(build_ipc_port_substitute_constructor_params(overrides)).expect(
        "built IpcPortSubstituteConstructorParams satisfy IpcPortSubstitute configuration invariants",
    )
}

/// Optional field overrides for [`build_ipc_port_contract_deps`].
#[derive(Clone, Default)]
pub struct IpcPortContractDepsOverrides {
    /// Optional replacement scenario map keyed by [`IpcSubstituteServiceState`].
    pub scenarios: Option<BTreeMap<IpcSubstituteServiceState, IpcCallDeps>>,
}

/// Builds a valid [`IpcPortContractDeps`] populating every [`IpcSubstituteServiceState::ALL`] scenario with `Arc<IpcPortSubstitute>` members for every [`IpcIdentifier::ALL`].
#[must_use]
pub fn build_ipc_port_contract_deps(
    overrides: IpcPortContractDepsOverrides,
) -> IpcPortContractDeps {
    let scenarios = overrides.scenarios.unwrap_or_else(|| {
        let mut map = BTreeMap::new();
        for state in IpcSubstituteServiceState::ALL {
            let mut members = IpcPortMemberMap::new();
            for member_id in IpcIdentifier::ALL {
                let declaration =
                    build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
                        member_id: Some(member_id),
                        ..IpcMemberDeclarationConstructorParamsOverrides::default()
                    });
                let substitute: SharedIpcPort = Arc::new(build_ipc_port_substitute(
                    IpcPortSubstituteConstructorParamsOverrides {
                        declaration: Some(declaration),
                        service_state: Some(state),
                        ..IpcPortSubstituteConstructorParamsOverrides::default()
                    },
                ));
                let _ = members.insert(member_id, substitute);
            }
            let _ = map.insert(state, IpcCallDeps { members });
        }
        map
    });
    IpcPortContractDeps { scenarios }
}

/// Optional field overrides for [`build_ipc_port_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcPortContractReportOverrides {
    /// Optional replacement verified [`IpcIdentifier`].
    pub member_id: Option<IpcIdentifier>,
    /// Optional replacement [`IpcProducerContractReport`].
    pub producer_report: Option<IpcProducerContractReport>,
    /// Optional replacement [`IpcConsumerContractReport`].
    pub consumer_report: Option<IpcConsumerContractReport>,
    /// Optional replacement count of verified outer-edge refusals.
    pub verified_outer_edge_refusals: Option<usize>,
    /// Optional replacement count of verified `XA-02` presence state transitions.
    pub verified_presence_state_transitions: Option<usize>,
}

/// Builds a valid [`IpcPortContractReport`] with consistent member identifier and non-zero verification tallies.
#[must_use]
pub fn build_ipc_port_contract_report(
    overrides: IpcPortContractReportOverrides,
) -> IpcPortContractReport {
    let member_id = overrides.member_id.unwrap_or(IpcIdentifier::UnixSocket);
    IpcPortContractReport {
        member_id,
        producer_report: overrides.producer_report.unwrap_or_else(|| {
            build_ipc_producer_contract_report(IpcProducerContractReportOverrides {
                member_id: Some(member_id),
                ..IpcProducerContractReportOverrides::default()
            })
        }),
        consumer_report: overrides.consumer_report.unwrap_or_else(|| {
            build_ipc_consumer_contract_report(IpcConsumerContractReportOverrides {
                member_id: Some(member_id),
                ..IpcConsumerContractReportOverrides::default()
            })
        }),
        verified_outer_edge_refusals: overrides.verified_outer_edge_refusals.unwrap_or(6),
        verified_presence_state_transitions: overrides
            .verified_presence_state_transitions
            .unwrap_or(3),
    }
}

/// Standalone function mock implementing [`super::RunIpcPortContractFn`] with zero extra parameters, zero configuration wrappers, and zero call-recording state.
#[must_use]
pub fn mock_run_ipc_port_contract<'a>(
    _deps: &'a IpcPortContractDeps,
    _params: IpcContractRunnerParams,
    _payload: IpcContractFixturePayload,
) -> IpcPortContractFuture<'a> {
    Box::pin(async {
        Ok(build_ipc_port_contract_report(
            IpcPortContractReportOverrides::default(),
        ))
    })
}
