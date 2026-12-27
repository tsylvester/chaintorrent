//! Reusable `test-support` builders for service-declaration reader/quorum parameters, deterministic `IBaseCapabilityProbePort` substitute, and standalone function mocks for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use chain_port::port::{
    ReadServiceDeclarationFuture, ReadServiceDeclarationOutputOverrides,
    ReadServiceDeclarationParams, ReadServiceDeclarationParamsOverrides,
    ReadServiceDeclarationPayload, ReadServiceDeclarationPayloadOverrides,
    ReadServiceDeclarationReturn, build_read_service_declaration_output,
    build_read_service_declaration_params, build_read_service_declaration_payload,
};

use crate::settings::{
    BaseChainAdapterSettings, BaseChainAdapterSettingsOverrides, BaseEndpointRole,
    HttpsRpcEndpointUrlConstructorParamsOverrides, build_base_chain_adapter_settings,
    build_https_rpc_endpoint_url,
};

use super::interface::{
    BaseEndpointProbeFuture, BaseEndpointProbeParams, BaseEndpointProbePayload,
    BaseEndpointProbeReturn, BaseProbeQuorumDeps, BaseProbeQuorumParams, BaseProbeQuorumPayload,
    BaseServiceDeclarationDeps, BaseServiceDeclarationParams, BaseServiceDeclarationPayload,
    IBaseCapabilityProbePort,
};
use super::mock::{
    BaseEndpointProbeSnapshotOverrides, DEFAULT_QUORUM_URL_1, DEFAULT_QUORUM_URL_2,
    DEFAULT_QUORUM_URL_3, build_base_endpoint_probe_snapshot,
};

/// Optional field overrides for [`build_base_service_declaration_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseServiceDeclarationParamsOverrides {
    /// Optional replacement `settings`.
    pub settings: Option<BaseChainAdapterSettings>,
    /// Optional replacement `request`.
    pub request: Option<ReadServiceDeclarationParams>,
}

/// Builds valid [`BaseServiceDeclarationParams`].
#[must_use]
pub fn build_base_service_declaration_params(
    overrides: BaseServiceDeclarationParamsOverrides,
) -> BaseServiceDeclarationParams {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_base_chain_adapter_settings(BaseChainAdapterSettingsOverrides::default())
    });
    let tls_form = settings.tls_profile_form();
    BaseServiceDeclarationParams {
        settings,
        request: overrides.request.unwrap_or_else(|| {
            build_read_service_declaration_params(ReadServiceDeclarationParamsOverrides {
                expected_tls_profile_form: Some(tls_form),
                ..ReadServiceDeclarationParamsOverrides::default()
            })
        }),
    }
}

/// Optional field overrides for [`build_base_service_declaration_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseServiceDeclarationPayloadOverrides {
    /// Optional replacement `request`.
    pub request: Option<ReadServiceDeclarationPayload>,
}

/// Builds valid [`BaseServiceDeclarationPayload`].
#[must_use]
pub fn build_base_service_declaration_payload(
    overrides: BaseServiceDeclarationPayloadOverrides,
) -> BaseServiceDeclarationPayload {
    BaseServiceDeclarationPayload {
        request:
            overrides.request.unwrap_or_else(|| {
                build_read_service_declaration_payload(
                    ReadServiceDeclarationPayloadOverrides::default(),
                )
            }),
    }
}

/// Optional field overrides for [`build_base_probe_quorum_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BaseProbeQuorumDepsOverrides {}

/// Builds [`BaseProbeQuorumDeps`].
#[must_use]
pub const fn build_base_probe_quorum_deps(
    _overrides: BaseProbeQuorumDepsOverrides,
) -> BaseProbeQuorumDeps {
    BaseProbeQuorumDeps {}
}

/// Optional field overrides for [`build_base_probe_quorum_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseProbeQuorumParamsOverrides {
    /// Optional replacement `settings`.
    pub settings: Option<BaseChainAdapterSettings>,
    /// Optional replacement `request`.
    pub request: Option<ReadServiceDeclarationParams>,
}

/// Builds valid [`BaseProbeQuorumParams`].
#[must_use]
pub fn build_base_probe_quorum_params(
    overrides: BaseProbeQuorumParamsOverrides,
) -> BaseProbeQuorumParams {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_base_chain_adapter_settings(BaseChainAdapterSettingsOverrides::default())
    });
    let tls_form = settings.tls_profile_form();
    BaseProbeQuorumParams {
        settings,
        request: overrides.request.unwrap_or_else(|| {
            build_read_service_declaration_params(ReadServiceDeclarationParamsOverrides {
                expected_tls_profile_form: Some(tls_form),
                ..ReadServiceDeclarationParamsOverrides::default()
            })
        }),
    }
}

/// Optional field overrides for [`build_base_probe_quorum_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseProbeQuorumPayloadOverrides {
    /// Optional replacement `probe_outcomes`.
    pub probe_outcomes: Option<Vec<BaseEndpointProbeReturn>>,
}

/// Builds valid [`BaseProbeQuorumPayload`] containing three agreeing Stage-1 `Base` snapshots.
#[must_use]
pub fn build_base_probe_quorum_payload(
    overrides: BaseProbeQuorumPayloadOverrides,
) -> BaseProbeQuorumPayload {
    BaseProbeQuorumPayload {
        probe_outcomes: overrides.probe_outcomes.unwrap_or_else(|| {
            vec![
                Ok(build_base_endpoint_probe_snapshot(
                    BaseEndpointProbeSnapshotOverrides {
                        endpoint: Some(build_https_rpc_endpoint_url(
                            HttpsRpcEndpointUrlConstructorParamsOverrides {
                                role: Some(BaseEndpointRole::QuorumRpc),
                                url: Some(DEFAULT_QUORUM_URL_1.to_owned()),
                            },
                        )),
                        ..BaseEndpointProbeSnapshotOverrides::default()
                    },
                )),
                Ok(build_base_endpoint_probe_snapshot(
                    BaseEndpointProbeSnapshotOverrides {
                        endpoint: Some(build_https_rpc_endpoint_url(
                            HttpsRpcEndpointUrlConstructorParamsOverrides {
                                role: Some(BaseEndpointRole::QuorumRpc),
                                url: Some(DEFAULT_QUORUM_URL_2.to_owned()),
                            },
                        )),
                        ..BaseEndpointProbeSnapshotOverrides::default()
                    },
                )),
                Ok(build_base_endpoint_probe_snapshot(
                    BaseEndpointProbeSnapshotOverrides {
                        endpoint: Some(build_https_rpc_endpoint_url(
                            HttpsRpcEndpointUrlConstructorParamsOverrides {
                                role: Some(BaseEndpointRole::QuorumRpc),
                                url: Some(DEFAULT_QUORUM_URL_3.to_owned()),
                            },
                        )),
                        ..BaseEndpointProbeSnapshotOverrides::default()
                    },
                )),
            ]
        }),
    }
}

/// Deterministic in-memory [`IBaseCapabilityProbePort`] substitute supporting scripted per-endpoint outcomes and zero-I/O call counting.
#[derive(Debug)]
pub struct StubBaseCapabilityProbePort {
    scripted_by_url: BTreeMap<String, BaseEndpointProbeReturn>,
    fallback_outcome: BaseEndpointProbeReturn,
    probe_call_count: AtomicUsize,
}

impl StubBaseCapabilityProbePort {
    /// Returns the total number of times [`IBaseCapabilityProbePort::probe_base_endpoint`] was invoked.
    #[must_use]
    pub fn probe_call_count(&self) -> usize {
        self.probe_call_count.load(Ordering::SeqCst)
    }
}

impl IBaseCapabilityProbePort for StubBaseCapabilityProbePort {
    fn probe_base_endpoint<'a>(
        &'a self,
        params: BaseEndpointProbeParams,
        _payload: BaseEndpointProbePayload,
    ) -> BaseEndpointProbeFuture<'a> {
        self.probe_call_count.fetch_add(1, Ordering::SeqCst);
        let outcome = self
            .scripted_by_url
            .get(params.endpoint.as_str())
            .cloned()
            .unwrap_or_else(|| self.fallback_outcome.clone());
        Box::pin(std::future::ready(outcome))
    }
}

/// Optional field overrides for [`build_stub_base_capability_probe_port`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StubBaseCapabilityProbePortOverrides {
    /// Optional per-endpoint scripted outcomes keyed by HTTPS URL string.
    pub scripted_by_url: Option<BTreeMap<String, BaseEndpointProbeReturn>>,
    /// Optional fallback outcome for endpoints absent from `scripted_by_url`.
    pub fallback_outcome: Option<BaseEndpointProbeReturn>,
}

/// Builds a deterministic in-memory [`StubBaseCapabilityProbePort`] substitute.
#[must_use]
pub fn build_stub_base_capability_probe_port(
    overrides: StubBaseCapabilityProbePortOverrides,
) -> StubBaseCapabilityProbePort {
    StubBaseCapabilityProbePort {
        scripted_by_url: overrides.scripted_by_url.unwrap_or_default(),
        fallback_outcome: overrides.fallback_outcome.unwrap_or_else(|| {
            Ok(build_base_endpoint_probe_snapshot(
                BaseEndpointProbeSnapshotOverrides::default(),
            ))
        }),
        probe_call_count: AtomicUsize::new(0),
    }
}

/// Standalone function mock matching [`super::EvaluateBaseProbeQuorumFn`].
#[allow(clippy::result_large_err)]
pub fn mock_evaluate_base_probe_quorum(
    _deps: &BaseProbeQuorumDeps,
    _params: BaseProbeQuorumParams,
    _payload: BaseProbeQuorumPayload,
) -> ReadServiceDeclarationReturn {
    Ok(build_read_service_declaration_output(
        ReadServiceDeclarationOutputOverrides::default(),
    ))
}

/// Standalone function mock matching [`super::ReadBaseServiceDeclarationFn`].
pub fn mock_read_base_service_declaration<'a>(
    _deps: BaseServiceDeclarationDeps<'a>,
    _params: BaseServiceDeclarationParams,
    _payload: BaseServiceDeclarationPayload,
) -> ReadServiceDeclarationFuture<'a> {
    Box::pin(std::future::ready(Ok(
        build_read_service_declaration_output(ReadServiceDeclarationOutputOverrides::default()),
    )))
}
