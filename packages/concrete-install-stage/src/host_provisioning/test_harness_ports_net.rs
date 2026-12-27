//! Deterministic in-memory port stubs (firewall, redirect, CAS, IPC, package host, ingest) for `host_provisioning` unit tests.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cas_port::error::{
    CasError, CasPreEffectDisposition, CasPreEffectRefusalErrorParams,
    CasTicketEligibleRefusalDetail,
};
use cas_port::port::{
    CasCallFuture, CasCallPayload, CasOutput, CasPortParams, ICasPort,
    build_cas_commit_artifact_output,
};
use firewall_port::error::{
    FirewallError, FirewallPreEffectDisposition, FirewallPreEffectRefusalDetail,
    FirewallPreEffectRefusalParams,
};
use firewall_port::port::{
    FirewallPortFuture, FirewallPortParams, FirewallPortPayload, IFirewallPort,
    build_firewall_output,
};
use ingest_port::declaration::{
    IngestIdentifier, UpstreamTarballProductConstructorParamsOverrides,
    build_upstream_tarball_product,
};
use ingest_port::error::{
    IngestError, RecoverableIngestRefusalDetail, RecoverableRefusalIngestErrorParams,
};
use ingest_port::port::{
    IIngestPort, IngestCallFuture, IngestOutput, IngestOutputFormDescriptor, IngestPortParams,
    IngestPortPayload,
};
use ipc_port::declaration::IpcIdentifier;
use ipc_port::error::{
    IpcError, IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcUnconsumedInputs,
    PreEffectRefusalErrorParams as IpcPreEffectRefusalErrorParams,
};
use ipc_port::port::{
    IIpcPort, IpcCallFuture, IpcOutputOverrides, IpcPortParams, IpcPortPayload, build_ipc_output,
};
use package_host_port::declaration::{
    LoopbackOutboundResponseView, LoopbackRegistryProductConstructorParamsOverrides,
    LoopbackRegistryView, PackageHostOperationKind, build_loopback_registry_product,
};
use package_host_port::error::{
    PackageHostError, PreEffectPackageHostRefusalDetail,
    PreEffectRefusalErrorParams as PackageHostPreEffectRefusalErrorParams,
};
use package_host_port::port::{
    IPackageHostPort, PackageHostCallFuture, PackageHostOutput, PackageHostPortParams,
    PackageHostPortPayload,
};
use redirect_port::declaration::build_redirect_output;
use redirect_port::error::{
    RedirectError, RedirectLiveRefusalDetail, RedirectPreEffectDisposition,
    RedirectPreEffectRefusalDetailParams,
};
use redirect_port::port::{
    IRedirectPort, RedirectObserveParams, RedirectObservePayload, RedirectPortCallFuture,
    RedirectPortObserveFuture, RedirectPortParams, RedirectSettlementObservation,
};

use super::test_harness_ports::StubOutcomeMode;

pub(super) struct StubFirewallPort {
    pub(super) mode: StubOutcomeMode,
    pub(super) calls: Arc<AtomicUsize>,
}

impl IFirewallPort for StubFirewallPort {
    fn invoke<'a>(
        &'a self,
        _params: FirewallPortParams,
        payload: FirewallPortPayload,
    ) -> FirewallPortFuture<'a> {
        let mode = self.mode;
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match mode {
                StubOutcomeMode::Succeed => Ok(build_firewall_output(Default::default())),
                StubOutcomeMode::FailValueRefusal | StubOutcomeMode::FailPreEffect => {
                    let disposition = match mode {
                        StubOutcomeMode::FailValueRefusal => {
                            FirewallPreEffectDisposition::ValueRefusal
                        }
                        StubOutcomeMode::FailPreEffect | StubOutcomeMode::Succeed => {
                            FirewallPreEffectDisposition::PreEffectFailure
                        }
                    };
                    Err(FirewallError::from_pre_effect_refusal(
                        FirewallPreEffectRefusalParams {
                            disposition,
                            detail: FirewallPreEffectRefusalDetail::LiveLeaseConflict,
                            unconsumed_presence_nonce: payload.into_unconsumed_presence_nonce(),
                        },
                    ))
                }
            }
        })
    }
}

pub(super) struct StubRedirectPort {
    pub(super) mode: StubOutcomeMode,
    pub(super) calls: Arc<AtomicUsize>,
}

impl IRedirectPort for StubRedirectPort {
    fn invoke<'a>(
        &'a self,
        _params: RedirectPortParams,
        payload: redirect_port::declaration::RedirectExecutionPayload,
    ) -> RedirectPortCallFuture<'a> {
        let mode = self.mode;
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match mode {
                StubOutcomeMode::Succeed => Ok(build_redirect_output(Default::default())),
                StubOutcomeMode::FailValueRefusal | StubOutcomeMode::FailPreEffect => {
                    let disposition = match mode {
                        StubOutcomeMode::FailValueRefusal => {
                            RedirectPreEffectDisposition::ValueRefusal
                        }
                        StubOutcomeMode::FailPreEffect | StubOutcomeMode::Succeed => {
                            RedirectPreEffectDisposition::PreEffectFailure
                        }
                    };
                    Err(RedirectError::from_pre_effect_refusal_detail(
                        RedirectPreEffectRefusalDetailParams {
                            disposition,
                            detail: RedirectLiveRefusalDetail::LiveLeaseConflict,
                            unconsumed_single_use: payload.into_unconsumed_single_use(),
                        },
                    ))
                }
            }
        })
    }

    fn observe_settlement<'a>(
        &'a self,
        _params: RedirectObserveParams,
        _payload: RedirectObservePayload,
    ) -> RedirectPortObserveFuture<'a> {
        Box::pin(async move { Ok(RedirectSettlementObservation::UnappliedOnHost) })
    }
}

pub(super) struct StubCasPort {
    pub(super) mode: StubOutcomeMode,
    pub(super) calls: Arc<AtomicUsize>,
}

impl ICasPort for StubCasPort {
    fn invoke<'a>(&'a self, params: CasPortParams, payload: CasCallPayload) -> CasCallFuture<'a> {
        let mode = self.mode;
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match mode {
                StubOutcomeMode::Succeed => Ok(CasOutput::CommitArtifact(
                    build_cas_commit_artifact_output(Default::default()),
                )),
                StubOutcomeMode::FailValueRefusal | StubOutcomeMode::FailPreEffect => {
                    let disposition = match mode {
                        StubOutcomeMode::FailValueRefusal => CasPreEffectDisposition::ValueRefusal,
                        StubOutcomeMode::FailPreEffect | StubOutcomeMode::Succeed => {
                            CasPreEffectDisposition::PreEffectFailure
                        }
                    };
                    Err(CasError::from_pre_effect_refusal(
                        CasPreEffectRefusalErrorParams {
                            disposition,
                            operation: params.plan_params.operation,
                            member: None,
                            detail: CasTicketEligibleRefusalDetail::SymlinkEntryRejected,
                            unconsumed_single_use_ticket: payload
                                .into_unconsumed_single_use_ticket(),
                        },
                    ))
                }
            }
        })
    }
}

pub(super) struct StubIpcPort {
    pub(super) mode: StubOutcomeMode,
    pub(super) calls: Arc<AtomicUsize>,
}

impl IIpcPort for StubIpcPort {
    fn invoke<'a>(&'a self, _params: IpcPortParams, payload: IpcPortPayload) -> IpcCallFuture<'a> {
        let mode = self.mode;
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match mode {
                StubOutcomeMode::Succeed => Ok(build_ipc_output(IpcOutputOverrides::default())),
                StubOutcomeMode::FailValueRefusal | StubOutcomeMode::FailPreEffect => {
                    let disposition = match mode {
                        StubOutcomeMode::FailValueRefusal => IpcPreEffectDisposition::ValueRefusal,
                        StubOutcomeMode::FailPreEffect | StubOutcomeMode::Succeed => {
                            IpcPreEffectDisposition::PreEffectFailure
                        }
                    };
                    Err(IpcError::from_pre_effect_refusal(
                        IpcPreEffectRefusalErrorParams {
                            disposition,
                            member_id: Some(IpcIdentifier::UnixSocket),
                            refusal_detail: IpcLiveRefusalDetail::LiveLeaseConflict,
                            unconsumed_inputs: IpcUnconsumedInputs {
                                control_principal: Some(payload.input.caller_principal),
                                presence_nonce: payload.input.presence_nonce,
                            },
                        },
                    ))
                }
            }
        })
    }
}

pub(super) struct StubPackageHostPort {
    pub(super) mode: StubOutcomeMode,
    pub(super) calls: Arc<AtomicUsize>,
}

impl IPackageHostPort for StubPackageHostPort {
    fn invoke<'a>(
        &'a self,
        params: PackageHostPortParams,
        payload: PackageHostPortPayload,
    ) -> PackageHostCallFuture<'a> {
        let mode = self.mode;
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match mode {
                StubOutcomeMode::Succeed => {
                    let expected_forms = params.expected_output_forms();
                    match params.plan_params.operation_kind {
                        PackageHostOperationKind::ServeLoopbackRequest
                        | PackageHostOperationKind::ResolveClientEvidenceAlias
                        | PackageHostOperationKind::SynthesizePortablePackument => {
                            Ok(PackageHostOutput::LoopbackRequestServed {
                                loopback_response: build_loopback_registry_product(
                                    LoopbackRegistryProductConstructorParamsOverrides {
                                        form_descriptor: Some(expected_forms.loopback_response),
                                        view: Some(LoopbackRegistryView::OutboundResponse(
                                            LoopbackOutboundResponseView::ReadinessAck {
                                                namespace: params.plan_params.namespace,
                                                authority_scope: params.plan_params.authority_scope,
                                            },
                                        )),
                                    },
                                ),
                            })
                        }
                    }
                }
                StubOutcomeMode::FailValueRefusal | StubOutcomeMode::FailPreEffect => {
                    let detail = match mode {
                        StubOutcomeMode::FailValueRefusal => {
                            PreEffectPackageHostRefusalDetail::KeyPayloadMismatch
                        }
                        StubOutcomeMode::FailPreEffect | StubOutcomeMode::Succeed => {
                            PreEffectPackageHostRefusalDetail::LiveLeaseConflict
                        }
                    };
                    Err(PackageHostError::from_pre_effect_refusal(
                        PackageHostPreEffectRefusalErrorParams {
                            detail,
                            unconsumed_single_use_inputs: payload.single_use_inputs,
                        },
                    ))
                }
            }
        })
    }
}

pub(super) struct StubIngestPort {
    pub(super) mode: StubOutcomeMode,
    pub(super) calls: Arc<AtomicUsize>,
}

impl IIngestPort for StubIngestPort {
    fn invoke<'a>(
        &'a self,
        params: IngestPortParams,
        payload: IngestPortPayload,
    ) -> IngestCallFuture<'a> {
        let mode = self.mode;
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match mode {
                StubOutcomeMode::Succeed => match params.expected_output_form() {
                    IngestOutputFormDescriptor::VerifiedTarball(form_descriptor) => Ok(
                        IngestOutput::VerifiedUpstreamTarball(build_upstream_tarball_product(
                            UpstreamTarballProductConstructorParamsOverrides {
                                form_descriptor: Some(form_descriptor),
                                view: None,
                            },
                        )),
                    ),
                    IngestOutputFormDescriptor::ValidatedAttestation(_)
                    | IngestOutputFormDescriptor::EscrowRecord(_) => {
                        Err(IngestError::from_recoverable_refusal(
                            RecoverableRefusalIngestErrorParams {
                                source_id: IngestIdentifier::Npm,
                                operation_kind: params.plan_params.operation_kind,
                                stage_idempotency_key: Some(payload.stage_idempotency_key),
                                detail: RecoverableIngestRefusalDetail::LiveLeaseConflict {
                                    active_fencing_token: None,
                                },
                                unconsumed_single_use_inputs: Default::default(),
                            },
                        ))
                    }
                },
                StubOutcomeMode::FailValueRefusal | StubOutcomeMode::FailPreEffect => {
                    let detail = match mode {
                        StubOutcomeMode::FailValueRefusal => {
                            RecoverableIngestRefusalDetail::DisallowedTlsProfile {
                                actual_form:
                                    protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                            }
                        }
                        StubOutcomeMode::FailPreEffect | StubOutcomeMode::Succeed => {
                            RecoverableIngestRefusalDetail::LiveLeaseConflict {
                                active_fencing_token: None,
                            }
                        }
                    };
                    Err(IngestError::from_recoverable_refusal(
                        RecoverableRefusalIngestErrorParams {
                            source_id: IngestIdentifier::Npm,
                            operation_kind: params.plan_params.operation_kind,
                            stage_idempotency_key: Some(payload.stage_idempotency_key),
                            detail,
                            unconsumed_single_use_inputs: Default::default(),
                        },
                    ))
                }
            }
        })
    }
}
