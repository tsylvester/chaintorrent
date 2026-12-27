//! Reusable `test-support` builders, scripted [`IBaseRpcWireExchange`], and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use std::collections::VecDeque;
use std::future::ready;
use std::sync::{Arc, Mutex};

use clock_port::call::{
    CallClockDeps, CallClockPayload, CallClockPayloadOverrides, build_call_clock_payload,
};
use clock_port::declaration::{ClockAuthorityScope, ClockIdentifier};
use serde_json::{Value, json};

use crate::error::{BaseHttpStatusCode, BaseHttpStatusCodeOverrides, build_base_http_status_code};
use crate::settings::{
    BaseChainAdapterSettings, BaseChainAdapterSettingsOverrides, BaseEndpointRole,
    DEFAULT_CALL_DEADLINE_MILLIS, HttpsRpcEndpointUrl,
    HttpsRpcEndpointUrlConstructorParamsOverrides, build_base_chain_adapter_settings,
    build_https_rpc_endpoint_url,
};

use super::interface::{
    BaseJsonRpcMethod, BaseJsonRpcRequest, BaseJsonRpcRequestConstructorParams,
    BaseJsonRpcResponse, BaseRpcTransportConfig, BaseRpcTransportDeps,
    BaseRpcTransportFuzzRegressionCase, BaseRpcTransportParams, BaseRpcTransportPayload,
    BaseRpcWireExchangeFuture, BaseRpcWireExchangeReturn, BaseRpcWireFault,
    BaseRpcWireRequestParams, BaseRpcWireResponse, BaseTlsChannelPolicy, BaseTlsNegotiationVerdict,
    DecodeJsonRpcResponseParams, ExecuteBaseJsonRpcFuture, IBaseRpcWireExchange,
    MAX_RPC_RESPONSE_BYTES,
};

/// Default request correlation identifier used by [`super`] test builders (`1`).
pub const DEFAULT_TEST_RPC_REQUEST_ID: u64 = 1_u64;

/// Optional field overrides for [`build_base_json_rpc_request_constructor_params`] and [`build_base_json_rpc_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseJsonRpcRequestConstructorParamsOverrides {
    /// Optional replacement `request_id`.
    pub request_id: Option<u64>,
    /// Optional replacement `method`.
    pub method: Option<BaseJsonRpcMethod>,
    /// Optional replacement `params_json`.
    pub params_json: Option<Value>,
    /// Optional replacement `endpoint_role`.
    pub endpoint_role: Option<BaseEndpointRole>,
}

/// Builds a valid [`BaseJsonRpcRequestConstructorParams`] with documented defaults and field overrides.
#[must_use]
pub fn build_base_json_rpc_request_constructor_params(
    overrides: BaseJsonRpcRequestConstructorParamsOverrides,
) -> BaseJsonRpcRequestConstructorParams {
    BaseJsonRpcRequestConstructorParams {
        request_id: overrides.request_id.unwrap_or(DEFAULT_TEST_RPC_REQUEST_ID),
        method: overrides.method.unwrap_or(BaseJsonRpcMethod::ChainId),
        params_json: overrides.params_json.unwrap_or_else(|| json!([])),
        endpoint_role: overrides
            .endpoint_role
            .unwrap_or(BaseEndpointRole::QuorumRpc),
    }
}

/// Builds a real validated [`BaseJsonRpcRequest`] via [`BaseJsonRpcRequest::try_new`].
#[must_use]
pub fn build_base_json_rpc_request(
    overrides: BaseJsonRpcRequestConstructorParamsOverrides,
) -> BaseJsonRpcRequest {
    BaseJsonRpcRequest::try_new(build_base_json_rpc_request_constructor_params(overrides))
        .expect("built BaseJsonRpcRequestConstructorParams satisfy request invariants")
}

/// Optional field overrides for [`build_decode_json_rpc_response_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodeJsonRpcResponseParamsOverrides {
    /// Optional replacement `endpoint_role`.
    pub endpoint_role: Option<BaseEndpointRole>,
    /// Optional replacement `expected_request_id`.
    pub expected_request_id: Option<u64>,
    /// Optional replacement `max_response_bytes`.
    pub max_response_bytes: Option<usize>,
    /// Optional replacement `attempts_made`.
    pub attempts_made: Option<u8>,
    /// Optional replacement `http_status_code`.
    pub http_status_code: Option<Option<BaseHttpStatusCode>>,
}

/// Builds a valid [`DecodeJsonRpcResponseParams`] with documented defaults and field overrides.
#[must_use]
pub fn build_decode_json_rpc_response_params(
    overrides: DecodeJsonRpcResponseParamsOverrides,
) -> DecodeJsonRpcResponseParams {
    DecodeJsonRpcResponseParams {
        endpoint_role: overrides
            .endpoint_role
            .unwrap_or(BaseEndpointRole::QuorumRpc),
        expected_request_id: overrides
            .expected_request_id
            .unwrap_or(DEFAULT_TEST_RPC_REQUEST_ID),
        max_response_bytes: overrides
            .max_response_bytes
            .unwrap_or(MAX_RPC_RESPONSE_BYTES),
        attempts_made: overrides.attempts_made.unwrap_or(1_u8),
        http_status_code: overrides.http_status_code.unwrap_or_else(|| {
            Some(build_base_http_status_code(BaseHttpStatusCodeOverrides {
                status_code: Some(200_u16),
            }))
        }),
    }
}

/// Optional field overrides for [`build_base_rpc_transport_config`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseRpcTransportConfigOverrides {
    /// Optional replacement [`BaseChainAdapterSettings`].
    pub settings: Option<BaseChainAdapterSettings>,
}

/// Builds a real validated [`BaseRpcTransportConfig`] via [`BaseRpcTransportConfig::try_new`].
#[must_use]
pub fn build_base_rpc_transport_config(
    overrides: BaseRpcTransportConfigOverrides,
) -> BaseRpcTransportConfig {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_base_chain_adapter_settings(BaseChainAdapterSettingsOverrides::default())
    });
    BaseRpcTransportConfig::try_new(settings)
        .expect("built BaseChainAdapterSettings satisfy BaseRpcTransportConfig invariants")
}

/// Optional field overrides for [`build_base_rpc_wire_request_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseRpcWireRequestParamsOverrides {
    /// Optional replacement `endpoint_role`.
    pub endpoint_role: Option<BaseEndpointRole>,
    /// Optional replacement `endpoint_url`.
    pub endpoint_url: Option<HttpsRpcEndpointUrl>,
    /// Optional replacement `tls_policy`.
    pub tls_policy: Option<BaseTlsChannelPolicy>,
    /// Optional replacement `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
    /// Optional replacement `max_response_bytes`.
    pub max_response_bytes: Option<usize>,
}

/// Builds a valid [`BaseRpcWireRequestParams`] with documented defaults and field overrides.
#[must_use]
pub fn build_base_rpc_wire_request_params(
    overrides: BaseRpcWireRequestParamsOverrides,
) -> BaseRpcWireRequestParams {
    let endpoint_role = overrides
        .endpoint_role
        .unwrap_or(BaseEndpointRole::QuorumRpc);
    let endpoint_url = overrides.endpoint_url.unwrap_or_else(|| {
        build_https_rpc_endpoint_url(HttpsRpcEndpointUrlConstructorParamsOverrides {
            role: Some(endpoint_role),
            url: None,
        })
    });
    let tls_policy = overrides.tls_policy.unwrap_or_else(|| {
        let config = build_base_rpc_transport_config(BaseRpcTransportConfigOverrides::default());
        config.tls_policy().clone()
    });
    BaseRpcWireRequestParams {
        endpoint_role,
        endpoint_url,
        tls_policy,
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
        max_response_bytes: overrides
            .max_response_bytes
            .unwrap_or(MAX_RPC_RESPONSE_BYTES),
    }
}

/// Optional field overrides for [`build_base_rpc_wire_response`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseRpcWireResponseOverrides {
    /// Optional replacement `tls_verdict`.
    pub tls_verdict: Option<BaseTlsNegotiationVerdict>,
    /// Optional replacement `http_status_code`.
    pub http_status_code: Option<u16>,
    /// Optional replacement `body_bytes`.
    pub body_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`BaseRpcWireResponse`] with documented defaults and field overrides.
#[must_use]
pub fn build_base_rpc_wire_response(
    overrides: BaseRpcWireResponseOverrides,
) -> BaseRpcWireResponse {
    BaseRpcWireResponse {
        tls_verdict: overrides
            .tls_verdict
            .unwrap_or(BaseTlsNegotiationVerdict::AdmittedPqHybrid),
        http_status_code: overrides.http_status_code.unwrap_or(200_u16),
        body_bytes: overrides
            .body_bytes
            .unwrap_or_else(|| br#"{"jsonrpc":"2.0","id":1,"result":"0x2105"}"#.to_vec()),
    }
}

/// Optional field overrides for [`build_base_rpc_transport_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseRpcTransportParamsOverrides {
    /// Optional replacement `config`.
    pub config: Option<BaseRpcTransportConfig>,
    /// Optional replacement `clock_identifier`.
    pub clock_identifier: Option<ClockIdentifier>,
    /// Optional replacement `clock_read_authority`.
    pub clock_read_authority: Option<ClockAuthorityScope>,
    /// Optional replacement `clock_wait_authority`.
    pub clock_wait_authority: Option<ClockAuthorityScope>,
    /// Optional replacement `endpoint_index`.
    pub endpoint_index: Option<usize>,
    /// Optional replacement `max_response_bytes`.
    pub max_response_bytes: Option<usize>,
}

/// Builds a valid [`BaseRpcTransportParams`] with documented defaults and field overrides.
#[must_use]
pub fn build_base_rpc_transport_params(
    overrides: BaseRpcTransportParamsOverrides,
) -> BaseRpcTransportParams {
    BaseRpcTransportParams {
        config: overrides.config.unwrap_or_else(|| {
            build_base_rpc_transport_config(BaseRpcTransportConfigOverrides::default())
        }),
        clock_identifier: overrides
            .clock_identifier
            .unwrap_or(ClockIdentifier::OsClock),
        clock_read_authority: overrides
            .clock_read_authority
            .unwrap_or(ClockAuthorityScope::WallAndMonotonicReadOnly),
        clock_wait_authority: overrides
            .clock_wait_authority
            .unwrap_or(ClockAuthorityScope::MonotonicReadAndWait),
        endpoint_index: overrides.endpoint_index.unwrap_or(0_usize),
        max_response_bytes: overrides
            .max_response_bytes
            .unwrap_or(MAX_RPC_RESPONSE_BYTES),
    }
}

/// Optional field overrides for [`build_base_rpc_transport_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseRpcTransportPayloadOverrides {
    /// Optional replacement `request`.
    pub request: Option<BaseJsonRpcRequest>,
    /// Optional replacement `clock_invocation_template`.
    pub clock_invocation_template: Option<CallClockPayload>,
    /// Optional replacement `retry_jitter_millis_per_attempt`.
    pub retry_jitter_millis_per_attempt: Option<Vec<u64>>,
}

/// Builds a valid [`BaseRpcTransportPayload`] with documented defaults and field overrides.
#[must_use]
pub fn build_base_rpc_transport_payload(
    overrides: BaseRpcTransportPayloadOverrides,
) -> BaseRpcTransportPayload {
    BaseRpcTransportPayload {
        request: overrides.request.unwrap_or_else(|| {
            build_base_json_rpc_request(BaseJsonRpcRequestConstructorParamsOverrides::default())
        }),
        clock_invocation_template: overrides
            .clock_invocation_template
            .unwrap_or_else(|| build_call_clock_payload(CallClockPayloadOverrides::default())),
        retry_jitter_millis_per_attempt: overrides
            .retry_jitter_millis_per_attempt
            .unwrap_or_else(|| vec![0_u64; 5_usize]),
    }
}

/// Fieldless overrides struct for [`build_base_rpc_transport_deps`] (both collaborators are handed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BaseRpcTransportDepsOverrides {}

/// Builds [`BaseRpcTransportDeps`] from handed `clock_deps` and `wire_exchange` collaborators.
#[must_use]
pub fn build_base_rpc_transport_deps(
    clock_deps: CallClockDeps,
    wire_exchange: Box<dyn IBaseRpcWireExchange>,
    _overrides: BaseRpcTransportDepsOverrides,
) -> BaseRpcTransportDeps {
    BaseRpcTransportDeps {
        clock_deps,
        wire_exchange,
    }
}

/// Optional field overrides for [`build_base_rpc_transport_fuzz_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseRpcTransportFuzzRegressionCaseOverrides {
    /// Optional replacement `raw_input`.
    pub raw_input: Option<Vec<u8>>,
}

/// Builds a [`BaseRpcTransportFuzzRegressionCase`] with documented defaults and field overrides.
#[must_use]
pub fn build_base_rpc_transport_fuzz_regression_case(
    overrides: BaseRpcTransportFuzzRegressionCaseOverrides,
) -> BaseRpcTransportFuzzRegressionCase {
    BaseRpcTransportFuzzRegressionCase {
        raw_input: overrides.raw_input.unwrap_or_else(|| b"{}".to_vec()),
    }
}

/// Recorded wire invocation captured by [`ScriptedBaseRpcWireExchange`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedRpcWireCall {
    /// Wire request parameters observed at send time.
    pub params: BaseRpcWireRequestParams,
    /// Serialized JSON-RPC `2.0` POST body observed at send time.
    pub body_bytes: Vec<u8>,
}

#[derive(Debug)]
struct ScriptedBaseRpcWireExchangeState {
    scripted_outcomes: VecDeque<BaseRpcWireExchangeReturn>,
    recorded_calls: Vec<RecordedRpcWireCall>,
}

/// Deterministic scripted [`IBaseRpcWireExchange`] test substitute operating with zero network sockets and zero lock guards across `.await`.
#[derive(Clone, Debug)]
pub struct ScriptedBaseRpcWireExchange {
    state: Arc<Mutex<ScriptedBaseRpcWireExchangeState>>,
}

impl ScriptedBaseRpcWireExchange {
    /// Constructs a scripted wire exchange returning `outcomes` in FIFO order.
    #[must_use]
    pub fn new(outcomes: Vec<BaseRpcWireExchangeReturn>) -> Self {
        Self {
            state: Arc::new(Mutex::new(ScriptedBaseRpcWireExchangeState {
                scripted_outcomes: VecDeque::from(outcomes),
                recorded_calls: Vec::new(),
            })),
        }
    }

    /// Returns a snapshot of every wire call recorded while polled.
    #[must_use]
    pub fn recorded_calls(&self) -> Vec<RecordedRpcWireCall> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.recorded_calls.clone()
    }

    /// Returns how many scripted outcomes remain unconsumed.
    #[must_use]
    pub fn remaining_outcomes(&self) -> usize {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.scripted_outcomes.len()
    }
}

impl IBaseRpcWireExchange for ScriptedBaseRpcWireExchange {
    fn send_json_rpc_post<'a>(
        &'a self,
        params: BaseRpcWireRequestParams,
        body_bytes: Vec<u8>,
    ) -> BaseRpcWireExchangeFuture<'a> {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            let mut guard = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .recorded_calls
                .push(RecordedRpcWireCall { params, body_bytes });
            guard
                .scripted_outcomes
                .pop_front()
                .unwrap_or(Err(BaseRpcWireFault::ConnectionRefused))
        })
    }
}

/// Production-typed standalone function mock matching [`super::ExecuteBaseJsonRpcFn`].
pub fn mock_execute_base_json_rpc<'a>(
    _deps: &'a BaseRpcTransportDeps,
    params: BaseRpcTransportParams,
    payload: BaseRpcTransportPayload,
) -> ExecuteBaseJsonRpcFuture<'a> {
    Box::pin(ready(Ok(BaseJsonRpcResponse {
        request_id: payload.request.request_id(),
        result_json: json!("0x2105"),
        observed_wall_clock_unix_millis: 1_700_000_000_000_u64,
        attempts_made: 1_u8,
        endpoint_role: payload.request.endpoint_role(),
        endpoint_index: params.endpoint_index,
    })))
}
