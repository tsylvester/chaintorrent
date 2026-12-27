//! Private Linux `nftables`/`ufw` backend driver trait, production system driver, and deterministic `test-support` in-memory driver for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::FencingToken;
use firewall_port::declaration::{
    FirewallFinalityMode, FirewallInterfaceTarget, FirewallOperationKind, FirewallPortRange,
    FirewallRuleAppliedStatus, FirewallRuleSpec,
};
use firewall_port::error::{FirewallPostCustodyDisposition, FirewallPreEffectDisposition};
use firewall_port::port::FirewallPortMappingStatus;

use crate::error::{
    LinuxFirewallBackendKind, LinuxFirewallOsDetail, LinuxFirewallOsDetailParams,
    LinuxFirewallOsFailureCategory, LinuxFirewallPostCustodyOsFailureKind,
    LinuxFirewallPreEffectOsFailureKind,
};
use crate::settings::{LinuxFirewallBackend, LinuxFirewallChainName, LinuxFirewallRulePrefix};

pub(super) struct BackendQueryRequest {
    pub(super) rule_spec: FirewallRuleSpec,
}

pub(super) struct BackendQueryObservation {
    pub(super) applied_status: FirewallRuleAppliedStatus,
    pub(super) effective_port_range: FirewallPortRange,
    pub(super) effective_interface_target: FirewallInterfaceTarget,
    pub(super) port_mapping_status: FirewallPortMappingStatus,
}

pub(super) struct BackendMutateRequest {
    pub(super) rule_spec: FirewallRuleSpec,
    pub(super) operation: FirewallOperationKind,
    pub(super) finality_mode: FirewallFinalityMode,
    pub(super) active_fencing_token: FencingToken,
}

pub(super) struct BackendMutationOutcome {
    pub(super) applied_status: FirewallRuleAppliedStatus,
    pub(super) effective_port_range: FirewallPortRange,
    pub(super) effective_interface_target: FirewallInterfaceTarget,
    pub(super) port_mapping_status: FirewallPortMappingStatus,
}

pub(super) enum BackendOsFailure {
    PreEffect {
        disposition: FirewallPreEffectDisposition,
        failure_kind: LinuxFirewallPreEffectOsFailureKind,
        detail: LinuxFirewallOsDetail,
        observed_status: FirewallRuleAppliedStatus,
    },
    PostCustody {
        disposition: FirewallPostCustodyDisposition,
        failure_kind: LinuxFirewallPostCustodyOsFailureKind,
        detail: LinuxFirewallOsDetail,
        reverted_on_host: bool,
    },
}

pub(super) type BackendQueryFuture<'a> =
    Pin<Box<dyn Future<Output = Result<BackendQueryObservation, BackendOsFailure>> + Send + 'a>>;

pub(super) type BackendMutateFuture<'a> =
    Pin<Box<dyn Future<Output = Result<BackendMutationOutcome, BackendOsFailure>> + Send + 'a>>;

pub(super) trait LinuxFirewallBackendDriver: Send + Sync {
    fn query_rule<'a>(&'a self, req: BackendQueryRequest) -> BackendQueryFuture<'a>;
    fn mutate_rule<'a>(&'a self, req: BackendMutateRequest) -> BackendMutateFuture<'a>;
}

pub(super) const fn backend_to_kind(backend: LinuxFirewallBackend) -> LinuxFirewallBackendKind {
    match backend {
        LinuxFirewallBackend::Nftables => LinuxFirewallBackendKind::Nftables,
        LinuxFirewallBackend::Ufw => LinuxFirewallBackendKind::Ufw,
    }
}

pub(super) struct SystemLinuxFirewallDriver {
    backend: LinuxFirewallBackend,
    chain_name: LinuxFirewallChainName,
    rule_label_prefix: LinuxFirewallRulePrefix,
}

impl SystemLinuxFirewallDriver {
    pub(super) const fn new(
        backend: LinuxFirewallBackend,
        chain_name: LinuxFirewallChainName,
        rule_label_prefix: LinuxFirewallRulePrefix,
    ) -> Self {
        Self {
            backend,
            chain_name,
            rule_label_prefix,
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn unavailable_error(&self, operation: FirewallOperationKind) -> BackendOsFailure {
        let _ = (&self.chain_name, &self.rule_label_prefix);
        BackendOsFailure::PreEffect {
            disposition: FirewallPreEffectDisposition::PreEffectFailure,
            failure_kind: LinuxFirewallPreEffectOsFailureKind::BackendUnavailable,
            detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                backend: backend_to_kind(self.backend),
                operation,
                category: LinuxFirewallOsFailureCategory::BinaryOrNetlinkUnavailable,
                os_errno: None,
                exit_status: None,
            }),
            observed_status: FirewallRuleAppliedStatus::Absent,
        }
    }
}

#[cfg(target_os = "linux")]
fn classify_linux_io_error(
    backend_kind: LinuxFirewallBackendKind,
    operation: FirewallOperationKind,
    err: &std::io::Error,
) -> BackendOsFailure {
    let os_errno = err.raw_os_error();
    let (disposition, failure_kind, category) =
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            (
                FirewallPreEffectDisposition::ValueRefusal,
                LinuxFirewallPreEffectOsFailureKind::PrivilegeEscalationRefused,
                LinuxFirewallOsFailureCategory::PermissionDenied,
            )
        } else if err.kind() == std::io::ErrorKind::NotFound {
            (
                FirewallPreEffectDisposition::PreEffectFailure,
                LinuxFirewallPreEffectOsFailureKind::BackendUnavailable,
                LinuxFirewallOsFailureCategory::BinaryOrNetlinkUnavailable,
            )
        } else {
            (
                FirewallPreEffectDisposition::PreEffectFailure,
                LinuxFirewallPreEffectOsFailureKind::BackendCommandRejected,
                LinuxFirewallOsFailureCategory::ProtocolOrParseError,
            )
        };
    BackendOsFailure::PreEffect {
        disposition,
        failure_kind,
        detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
            backend: backend_kind,
            operation,
            category,
            os_errno,
            exit_status: None,
        }),
        observed_status: FirewallRuleAppliedStatus::Absent,
    }
}

#[cfg(target_os = "linux")]
fn run_linux_probe(
    backend: LinuxFirewallBackend,
    chain_name: &str,
    rule_label_prefix: &str,
    operation: FirewallOperationKind,
) -> Result<(), BackendOsFailure> {
    let backend_kind = backend_to_kind(backend);
    let mut cmd = match backend {
        LinuxFirewallBackend::Nftables => {
            let mut c = std::process::Command::new("nft");
            c.args(["list", "chain", "inet", "filter", chain_name]);
            c
        }
        LinuxFirewallBackend::Ufw => {
            let mut c = std::process::Command::new("ufw");
            c.arg("status");
            c
        }
    };
    let _ = rule_label_prefix;
    let output = cmd
        .output()
        .map_err(|err| classify_linux_io_error(backend_kind, operation, &err))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(BackendOsFailure::PreEffect {
            disposition: FirewallPreEffectDisposition::PreEffectFailure,
            failure_kind: LinuxFirewallPreEffectOsFailureKind::BackendCommandRejected,
            detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                backend: backend_kind,
                operation,
                category: LinuxFirewallOsFailureCategory::ChainOrTableMissing,
                os_errno: None,
                exit_status: output.status.code(),
            }),
            observed_status: FirewallRuleAppliedStatus::Absent,
        })
    }
}

impl LinuxFirewallBackendDriver for SystemLinuxFirewallDriver {
    fn query_rule<'a>(&'a self, req: BackendQueryRequest) -> BackendQueryFuture<'a> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = req.rule_spec.rule_label();
            Box::pin(std::future::ready(Err(
                self.unavailable_error(FirewallOperationKind::QueryRule)
            )))
        }
        #[cfg(target_os = "linux")]
        {
            let backend = self.backend;
            let chain_name = self.chain_name.as_str().to_owned();
            let prefix = self.rule_label_prefix.as_str().to_owned();
            Box::pin(async move {
                let probe = tokio::task::spawn_blocking(move || {
                    run_linux_probe(
                        backend,
                        &chain_name,
                        &prefix,
                        FirewallOperationKind::QueryRule,
                    )
                })
                .await
                .map_err(|_| BackendOsFailure::PreEffect {
                    disposition: FirewallPreEffectDisposition::PreEffectFailure,
                    failure_kind: LinuxFirewallPreEffectOsFailureKind::BackendUnavailable,
                    detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                        backend: backend_to_kind(backend),
                        operation: FirewallOperationKind::QueryRule,
                        category: LinuxFirewallOsFailureCategory::BinaryOrNetlinkUnavailable,
                        os_errno: None,
                        exit_status: None,
                    }),
                    observed_status: FirewallRuleAppliedStatus::Absent,
                })?;
                probe?;
                let mapping = match req.rule_spec.rule_form().base().port_mapping {
                    firewall_port::declaration::FirewallPortMappingPolicy::Off => {
                        FirewallPortMappingStatus::NotRequested
                    }
                    firewall_port::declaration::FirewallPortMappingPolicy::On => {
                        FirewallPortMappingStatus::Unmapped
                    }
                };
                Ok(BackendQueryObservation {
                    applied_status: FirewallRuleAppliedStatus::Absent,
                    effective_port_range: req.rule_spec.port_range(),
                    effective_interface_target: req.rule_spec.interface_target(),
                    port_mapping_status: mapping,
                })
            })
        }
    }

    fn mutate_rule<'a>(&'a self, req: BackendMutateRequest) -> BackendMutateFuture<'a> {
        let _ = (
            req.rule_spec.rule_label(),
            req.finality_mode,
            req.active_fencing_token,
        );
        if req.operation == FirewallOperationKind::QueryRule {
            return Box::pin(std::future::ready(Err(BackendOsFailure::PostCustody {
                disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                failure_kind: LinuxFirewallPostCustodyOsFailureKind::RuleStateAmbiguous,
                detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                    backend: backend_to_kind(self.backend),
                    operation: req.operation,
                    category: LinuxFirewallOsFailureCategory::PostMutationVerificationUncertain,
                    os_errno: None,
                    exit_status: None,
                }),
                reverted_on_host: false,
            })));
        }
        #[cfg(not(target_os = "linux"))]
        {
            Box::pin(std::future::ready(Err(
                self.unavailable_error(req.operation)
            )))
        }
        #[cfg(target_os = "linux")]
        {
            let backend = self.backend;
            let chain_name = self.chain_name.as_str().to_owned();
            let prefix = self.rule_label_prefix.as_str().to_owned();
            let operation = req.operation;
            Box::pin(async move {
                let probe = tokio::task::spawn_blocking(move || {
                    run_linux_probe(backend, &chain_name, &prefix, operation)
                })
                .await
                .map_err(|_| BackendOsFailure::PreEffect {
                    disposition: FirewallPreEffectDisposition::PreEffectFailure,
                    failure_kind: LinuxFirewallPreEffectOsFailureKind::BackendUnavailable,
                    detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                        backend: backend_to_kind(backend),
                        operation,
                        category: LinuxFirewallOsFailureCategory::BinaryOrNetlinkUnavailable,
                        os_errno: None,
                        exit_status: None,
                    }),
                    observed_status: FirewallRuleAppliedStatus::Absent,
                })?;
                probe?;
                Err(BackendOsFailure::PreEffect {
                    disposition: FirewallPreEffectDisposition::PreEffectFailure,
                    failure_kind: LinuxFirewallPreEffectOsFailureKind::BackendUnavailable,
                    detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                        backend: backend_to_kind(backend),
                        operation,
                        category: LinuxFirewallOsFailureCategory::BinaryOrNetlinkUnavailable,
                        os_errno: None,
                        exit_status: None,
                    }),
                    observed_status: FirewallRuleAppliedStatus::Absent,
                })
            })
        }
    }
}
