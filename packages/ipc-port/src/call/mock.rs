//! Reusable `test-support` owned-object `Overrides` and `build_*` builders plus standalone function mocks for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalViewOverrides, PrincipalId, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalViewOverrides,
    build_evm_bytes20_principal_view, build_principal_id, build_protocol_bytes64_principal_view,
};

use crate::declaration::{
    IpcIdentifier, IpcMemberDeclaration, IpcMemberDeclarationConstructorParamsOverrides,
    MIN_CONTROL_AUTH_TOKEN_BYTES, build_ipc_member_declaration,
};
use crate::port::{
    IpcCallFuture, IpcInput, IpcOutputOverrides, IpcPortParams, IpcPortParamsOverrides,
    IpcPortPayloadOverrides, build_ipc_output, build_ipc_port_params, build_ipc_port_payload,
};

use super::interface::{
    DEFAULT_CONTRACT_SAMPLES_PER_FORM, IpcCallDeps, IpcCallParams, IpcCallPayload,
    IpcConsumerContractFuture, IpcConsumerContractReport, IpcContractFixturePayload,
    IpcContractRunnerParams, IpcControlAuthTokenMap, IpcPortMemberMap, IpcProducerContractFuture,
    IpcProducerContractReport,
};

const DEFAULT_CONTRACT_SEED: u64 = 0x5EED_010C_u64;
const DEFAULT_OBSERVED_AT_UNIX_MILLIS: u64 = 1_700_000_005_000_u64;
const DEFAULT_CONTROL_AUTH_TOKEN_BYTE: u8 = 0x9E_u8;
const DEFAULT_FINGERPRINT_DIGEST_KEY_BYTES: &[u8] = b"chaintorrent-ipc-call-fingerprint-key-01";

/// Optional field overrides for [`build_ipc_call_deps`].
#[derive(Clone, Default)]
pub struct IpcCallDepsOverrides {
    /// Optional replacement [`IpcPortMemberMap`] of constructed [`super::SharedIpcPort`] members.
    pub members: Option<IpcPortMemberMap>,
}

/// Builds an [`IpcCallDeps`] defaulting `members` to an empty `BTreeMap` so callers supply concrete or substitute `IIpcPort` handles explicitly.
#[must_use]
pub fn build_ipc_call_deps(overrides: IpcCallDepsOverrides) -> IpcCallDeps {
    IpcCallDeps {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_ipc_call_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcCallParamsOverrides {
    /// Optional replacement plan-selected [`IpcIdentifier`].
    pub identifier: Option<IpcIdentifier>,
    /// Optional replacement handle-scoped [`IpcPortParams`].
    pub port_params: Option<IpcPortParams>,
}

/// Builds valid [`IpcCallParams`] defaulting to `IpcIdentifier::UnixSocket` and [`build_ipc_port_params`] defaults.
#[must_use]
pub fn build_ipc_call_params(overrides: IpcCallParamsOverrides) -> IpcCallParams {
    IpcCallParams {
        identifier: overrides.identifier.unwrap_or(IpcIdentifier::UnixSocket),
        port_params: overrides
            .port_params
            .unwrap_or_else(|| build_ipc_port_params(IpcPortParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_ipc_call_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IpcCallPayloadOverrides {
    /// Optional replacement per-run [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement `64`-byte [`InputFingerprint`].
    pub input_fingerprint: Option<InputFingerprint>,
    /// Optional replacement caller-supplied observation timestamp in Unix milliseconds.
    pub observed_at_unix_millis: Option<u64>,
    /// Optional replacement move-only [`IpcInput`].
    pub input: Option<IpcInput>,
}

/// Builds a valid move-only [`IpcCallPayload`] composing consistent `StageIdempotencyKey`, `IpcInput`, matching `InputFingerprint`, and `observed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`.
#[must_use]
pub fn build_ipc_call_payload(overrides: IpcCallPayloadOverrides) -> IpcCallPayload {
    let port_payload = build_ipc_port_payload(IpcPortPayloadOverrides {
        idempotency_key: overrides.idempotency_key,
        input_fingerprint: overrides.input_fingerprint,
        observed_at_unix_millis: overrides.observed_at_unix_millis,
        input: overrides.input,
    });
    IpcCallPayload {
        idempotency_key: port_payload.idempotency_key,
        input_fingerprint: port_payload.input_fingerprint,
        observed_at_unix_millis: port_payload.observed_at_unix_millis,
        input: port_payload.input,
    }
}

/// Standalone function mock implementing [`super::CallIpcFn`] with zero extra parameters, zero configuration wrappers, and zero call-recording state.
#[must_use]
pub fn mock_call_ipc<'a>(
    _deps: &'a IpcCallDeps,
    _params: IpcCallParams,
    _payload: IpcCallPayload,
) -> IpcCallFuture<'a> {
    Box::pin(async { Ok(build_ipc_output(IpcOutputOverrides::default())) })
}

/// Optional field overrides for [`build_ipc_contract_runner_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcContractRunnerParamsOverrides {
    /// Optional replacement validated [`IpcMemberDeclaration`].
    pub declaration: Option<IpcMemberDeclaration>,
    /// Optional replacement deterministic RNG seed.
    pub seed: Option<u64>,
    /// Optional replacement per-form multi-sample count.
    pub sample_count_per_form: Option<usize>,
}

/// Builds valid [`IpcContractRunnerParams`] defaulting `sample_count_per_form` to [`DEFAULT_CONTRACT_SAMPLES_PER_FORM`].
#[must_use]
pub fn build_ipc_contract_runner_params(
    overrides: IpcContractRunnerParamsOverrides,
) -> IpcContractRunnerParams {
    IpcContractRunnerParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides::default())
        }),
        seed: overrides.seed.unwrap_or(DEFAULT_CONTRACT_SEED),
        sample_count_per_form: overrides
            .sample_count_per_form
            .unwrap_or(DEFAULT_CONTRACT_SAMPLES_PER_FORM),
    }
}

/// Optional field overrides for [`build_ipc_contract_fixture_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpcContractFixturePayloadOverrides {
    /// Optional replacement `Base` (`EvmBytes20`) installing [`PrincipalId`].
    pub installing_evm_principal: Option<PrincipalId>,
    /// Optional replacement `Chain_PQ` (`ProtocolBytes64`) installing [`PrincipalId`].
    pub installing_pq_principal: Option<PrincipalId>,
    /// Optional replacement ordered [`IpcControlAuthTokenMap`].
    pub control_auth_tokens: Option<IpcControlAuthTokenMap>,
    /// Optional replacement `VerificationSecret` `KMAC256` fingerprint digest key [`SecretWrapper`].
    pub fingerprint_digest_key: Option<SecretWrapper>,
    /// Optional replacement caller-supplied Unix observation timestamp in milliseconds.
    pub observed_at_unix_millis: Option<u64>,
}

/// Builds a valid [`IpcContractFixturePayload`] pairing `EvmBytes20` and `ProtocolBytes64` installing principals, memory-only `VerificationSecret` control token and digest key fixtures, and deterministic `observed_at_unix_millis`.
#[must_use]
pub fn build_ipc_contract_fixture_payload(
    overrides: IpcContractFixturePayloadOverrides,
) -> IpcContractFixturePayload {
    let default_token_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
    };
    let default_digest_key_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: DEFAULT_FINGERPRINT_DIGEST_KEY_BYTES.len(),
    };
    IpcContractFixturePayload {
        installing_evm_principal: overrides.installing_evm_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: Some(PrincipalIdView::EvmBytes20(
                    build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides::default()),
                )),
            })
        }),
        installing_pq_principal: overrides.installing_pq_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                view: Some(PrincipalIdView::ProtocolBytes64(
                    build_protocol_bytes64_principal_view(
                        ProtocolBytes64PrincipalViewOverrides::default(),
                    ),
                )),
            })
        }),
        control_auth_tokens: overrides.control_auth_tokens.unwrap_or_else(|| {
            let token = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(default_token_form),
                secret_bytes: Some(vec![
                    DEFAULT_CONTROL_AUTH_TOKEN_BYTE;
                    MIN_CONTROL_AUTH_TOKEN_BYTES
                ]),
            });
            BTreeMap::from([(default_token_form, token)])
        }),
        fingerprint_digest_key: overrides.fingerprint_digest_key.unwrap_or_else(|| {
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(default_digest_key_form),
                secret_bytes: Some(DEFAULT_FINGERPRINT_DIGEST_KEY_BYTES.to_vec()),
            })
        }),
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or(DEFAULT_OBSERVED_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_ipc_producer_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcProducerContractReportOverrides {
    /// Optional replacement verified [`IpcIdentifier`].
    pub member_id: Option<IpcIdentifier>,
    /// Optional replacement verified combinations count.
    pub verified_combinations: Option<usize>,
    /// Optional replacement verified samples count.
    pub verified_samples: Option<usize>,
}

/// Builds a valid [`IpcProducerContractReport`].
#[must_use]
pub fn build_ipc_producer_contract_report(
    overrides: IpcProducerContractReportOverrides,
) -> IpcProducerContractReport {
    IpcProducerContractReport {
        member_id: overrides.member_id.unwrap_or(IpcIdentifier::UnixSocket),
        verified_combinations: overrides.verified_combinations.unwrap_or(1),
        verified_samples: overrides
            .verified_samples
            .unwrap_or(DEFAULT_CONTRACT_SAMPLES_PER_FORM),
    }
}

/// Optional field overrides for [`build_ipc_consumer_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcConsumerContractReportOverrides {
    /// Optional replacement verified [`IpcIdentifier`].
    pub member_id: Option<IpcIdentifier>,
    /// Optional replacement verified accepted-cases count.
    pub verified_accepted_cases: Option<usize>,
    /// Optional replacement verified unaccepted-descriptor refusals count.
    pub verified_unaccepted_descriptor_refusals: Option<usize>,
    /// Optional replacement verified bound checks count.
    pub verified_bound_checks: Option<usize>,
    /// Optional replacement verified value refusals with recovery count.
    pub verified_value_refusals_with_recovery: Option<usize>,
}

/// Builds a valid [`IpcConsumerContractReport`].
#[must_use]
pub fn build_ipc_consumer_contract_report(
    overrides: IpcConsumerContractReportOverrides,
) -> IpcConsumerContractReport {
    IpcConsumerContractReport {
        member_id: overrides.member_id.unwrap_or(IpcIdentifier::UnixSocket),
        verified_accepted_cases: overrides.verified_accepted_cases.unwrap_or(1),
        verified_unaccepted_descriptor_refusals: overrides
            .verified_unaccepted_descriptor_refusals
            .unwrap_or(1),
        verified_bound_checks: overrides.verified_bound_checks.unwrap_or(1),
        verified_value_refusals_with_recovery: overrides
            .verified_value_refusals_with_recovery
            .unwrap_or(1),
    }
}

/// Standalone function mock implementing [`super::RunIpcProducerContractFn`] with zero extra parameters, zero configuration wrappers, and zero call-recording state.
#[must_use]
pub fn mock_run_ipc_producer_contract<'a>(
    _deps: &'a IpcCallDeps,
    _params: IpcContractRunnerParams,
    _payload: IpcContractFixturePayload,
) -> IpcProducerContractFuture<'a> {
    Box::pin(async {
        Ok(build_ipc_producer_contract_report(
            IpcProducerContractReportOverrides::default(),
        ))
    })
}

/// Standalone function mock implementing [`super::RunIpcConsumerContractFn`] with zero extra parameters, zero configuration wrappers, and zero call-recording state.
#[must_use]
pub fn mock_run_ipc_consumer_contract<'a>(
    _deps: &'a IpcCallDeps,
    _params: IpcContractRunnerParams,
    _payload: IpcContractFixturePayload,
) -> IpcConsumerContractFuture<'a> {
    Box::pin(async {
        Ok(build_ipc_consumer_contract_report(
            IpcConsumerContractReportOverrides::default(),
        ))
    })
}
