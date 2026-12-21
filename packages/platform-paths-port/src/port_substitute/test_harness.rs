//! Shared async polling helper, thread-safety assertions, and defective `IPlatformPathsPort` fixtures for [`super::test`].

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::single_use_wrapper::build_single_use_wrapper;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::acceptance::{
    PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceParams, PlatformPathsAcceptancePayload,
    accept_platform_paths,
};
use crate::declaration::{
    PathSyntaxKind, PlatformPathsIdentifier, PlatformPathsMemberDeclaration,
    PlatformPathsOutputForms, PrincipalPermissionScope, StoreRootKind,
};
use crate::error::{
    MemberSourceErrorParams, NonReplayPlatformPathsRefusalDetail, PlatformPathsDisposition,
    PlatformPathsError, PlatformPathsFailedCapability, PlatformPathsFailureContext,
    PlatformPathsRecoveryAction, PlatformPathsRefusalDetail, PreEffectMemberSourceRecoveryParams,
    PreEffectPlatformPathsDisposition, PreEffectRefusalRecoveryParams, RefusalDetailErrorParams,
};
use crate::port::{
    DiscoveredPlatformPaths, DiscoveredPlatformPathsConstructorParams, IPlatformPathsPort,
    PlatformPathsCallFuture, PlatformPathsDiscoveryInput, PlatformPathsPortParams,
    PlatformPathsPortPayload, ProductErrorToFamilyErrorParams, StoreRootDirectoryProduct,
    StoreRootDirectoryProductConstructorParams, StoreRootDirectoryView,
};

pub(super) const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
pub(super) const fn assert_send<T: Send>(_value: &T) {}

pub(super) fn poll_ready<T>(
    mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>,
) -> Result<T, &'static str> {
    let mut context = Context::from_waker(Waker::noop());
    for _ in 0_usize..4_096_usize {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return Ok(output);
        }
    }
    Err("future did not resolve within 4096 polls")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DummyHostError;

impl fmt::Display for DummyHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("dummy outer host error")
    }
}

impl Error for DummyHostError {}

#[derive(Clone, Copy, Debug)]
pub(super) enum DefectivePortMode {
    NonDeterministicRepeat,
    CoincidingAcrossPrincipals,
    CoincidingAcrossPermissionScopes,
    RefuseAfterCallCount {
        fail_after: usize,
        disposition: PlatformPathsDisposition,
    },
    RefuseWhenCorrelationByteDiffers {
        baseline_first_byte: u8,
        disposition: PlatformPathsDisposition,
    },
    OuterRefusalWrongDisposition {
        disposition: PreEffectPlatformPathsDisposition,
        capability: PlatformPathsFailedCapability,
        action: PlatformPathsRecoveryAction,
    },
    OuterRefusalMissingMemberSource {
        disposition: PlatformPathsDisposition,
        capability: PlatformPathsFailedCapability,
        action: PlatformPathsRecoveryAction,
    },
    OuterRefusalWrongContext {
        disposition: PreEffectPlatformPathsDisposition,
        capability: PlatformPathsFailedCapability,
        action: PlatformPathsRecoveryAction,
    },
    OuterRefusalWrongAttribution {
        disposition: PreEffectPlatformPathsDisposition,
        capability: PlatformPathsFailedCapability,
        action: PlatformPathsRecoveryAction,
    },
    OuterRefusalNonEmptySingleUse {
        disposition: PreEffectPlatformPathsDisposition,
        capability: PlatformPathsFailedCapability,
        action: PlatformPathsRecoveryAction,
    },
    EmitWrongOutputForms,
}

pub(super) struct DefectiveContractPort {
    declaration: PlatformPathsMemberDeclaration,
    mode: DefectivePortMode,
    call_counter: AtomicUsize,
}

impl DefectiveContractPort {
    pub(super) fn new(
        declaration: PlatformPathsMemberDeclaration,
        mode: DefectivePortMode,
    ) -> Self {
        Self {
            declaration,
            mode,
            call_counter: AtomicUsize::new(0_usize),
        }
    }

    pub(super) fn into_port_arc(self) -> std::sync::Arc<dyn IPlatformPathsPort> {
        let port: std::sync::Arc<dyn IPlatformPathsPort> = std::sync::Arc::new(self);
        port
    }

    fn build_bundle(
        output_forms: PlatformPathsOutputForms,
        prefix: &str,
    ) -> crate::port::DiscoveredPlatformPathsTryNewReturn {
        let slot_spec = output_forms.slot_spec();
        let mut store_roots = BTreeMap::new();
        for kind in StoreRootKind::ALL {
            let short = match kind {
                StoreRootKind::Config => "c",
                StoreRootKind::PlaintextCas => "p",
                StoreRootKind::CiphertextStore => "x",
                StoreRootKind::JobStore => "j",
                StoreRootKind::LogsAndMetrics => "l",
                StoreRootKind::Temporary => "t",
            };
            let directory_path = match slot_spec.path_syntax() {
                PathSyntaxKind::PosixAbsolute => format!("/{prefix}/{short}"),
                PathSyntaxKind::WindowsAbsolute => format!("C:\\{prefix}\\{short}"),
            };
            let view = StoreRootDirectoryView {
                store_root_kind: kind,
                holder_principal_form: output_forms.holder_principal(),
                path_syntax: slot_spec.path_syntax(),
                permission_scope: slot_spec.permission_scope(),
                path_byte_limit: slot_spec.path_byte_limit(),
                directory_path,
            };
            let product =
                StoreRootDirectoryProduct::try_new(StoreRootDirectoryProductConstructorParams {
                    form_descriptor: output_forms.store_root(kind),
                    view,
                })?;
            store_roots.insert(kind, product);
        }
        DiscoveredPlatformPaths::try_new(DiscoveredPlatformPathsConstructorParams {
            output_forms,
            store_roots,
        })
    }
}

impl IPlatformPathsPort for DefectiveContractPort {
    fn discover<'a>(
        &'a self,
        params: PlatformPathsPortParams,
        payload: PlatformPathsPortPayload,
    ) -> PlatformPathsCallFuture<'a> {
        let call_num = self.call_counter.fetch_add(1_usize, Ordering::SeqCst);
        let declaration = self.declaration.clone();
        let mode = self.mode;
        Box::pin(async move {
            let member = declaration.member();
            let input_forms = payload.input_forms();
            let execution_key = payload.execution_key;
            let err_ctx = ProductErrorToFamilyErrorParams {
                execution_key: Some(execution_key),
                member: Some(member),
                principal_form: Some(input_forms.holder_principal),
            };
            match mode {
                DefectivePortMode::OuterRefusalWrongDisposition {
                    disposition,
                    capability,
                    action,
                } => {
                    return Err(
                        PlatformPathsError::from_pre_effect_member_source_with_recovery(
                            PreEffectMemberSourceRecoveryParams {
                                disposition,
                                context: PlatformPathsFailureContext {
                                    execution_key: Some(execution_key),
                                    member: Some(member),
                                    principal_form: Some(input_forms.holder_principal),
                                    store_root: None,
                                    failed_capability: capability,
                                    recovery_action: action,
                                },
                                source: Box::new(DummyHostError),
                                unconsumed_single_use_inputs:
                                    PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                            },
                        ),
                    );
                }
                DefectivePortMode::OuterRefusalMissingMemberSource {
                    disposition,
                    capability,
                    action,
                } => {
                    return Err(PlatformPathsError::from_refusal_detail(
                        RefusalDetailErrorParams {
                            disposition,
                            context: PlatformPathsFailureContext {
                                execution_key: Some(execution_key),
                                member: Some(member),
                                principal_form: Some(input_forms.holder_principal),
                                store_root: None,
                                failed_capability: capability,
                                recovery_action: action,
                            },
                            detail: PlatformPathsRefusalDetail::LiveLeaseConflict,
                        },
                    ));
                }
                DefectivePortMode::OuterRefusalWrongContext {
                    disposition,
                    capability,
                    action,
                } => {
                    return Err(
                        PlatformPathsError::from_pre_effect_member_source_with_recovery(
                            PreEffectMemberSourceRecoveryParams {
                                disposition,
                                context: PlatformPathsFailureContext {
                                    execution_key: Some(execution_key),
                                    member: Some(member),
                                    principal_form: Some(input_forms.holder_principal),
                                    store_root: None,
                                    failed_capability: capability,
                                    recovery_action: action,
                                },
                                source: Box::new(DummyHostError),
                                unconsumed_single_use_inputs:
                                    PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                            },
                        ),
                    );
                }
                DefectivePortMode::OuterRefusalWrongAttribution {
                    disposition,
                    capability,
                    action,
                } => {
                    let wrong_member = match member {
                        PlatformPathsIdentifier::Linux => PlatformPathsIdentifier::Macos,
                        PlatformPathsIdentifier::Macos | PlatformPathsIdentifier::Windows => {
                            PlatformPathsIdentifier::Linux
                        }
                    };
                    return Err(
                        PlatformPathsError::from_pre_effect_member_source_with_recovery(
                            PreEffectMemberSourceRecoveryParams {
                                disposition,
                                context: PlatformPathsFailureContext {
                                    execution_key: Some(execution_key),
                                    member: Some(wrong_member),
                                    principal_form: Some(input_forms.holder_principal),
                                    store_root: None,
                                    failed_capability: capability,
                                    recovery_action: action,
                                },
                                source: Box::new(DummyHostError),
                                unconsumed_single_use_inputs:
                                    PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                            },
                        ),
                    );
                }
                DefectivePortMode::OuterRefusalNonEmptySingleUse {
                    disposition,
                    capability,
                    action,
                } => {
                    return Err(
                        PlatformPathsError::from_pre_effect_member_source_with_recovery(
                            PreEffectMemberSourceRecoveryParams {
                                disposition,
                                context: PlatformPathsFailureContext {
                                    execution_key: Some(execution_key),
                                    member: Some(member),
                                    principal_form: Some(input_forms.holder_principal),
                                    store_root: None,
                                    failed_capability: capability,
                                    recovery_action: action,
                                },
                                source: Box::new(DummyHostError),
                                unconsumed_single_use_inputs: vec![build_single_use_wrapper(
                                    Default::default(),
                                )],
                            },
                        ),
                    );
                }
                DefectivePortMode::RefuseAfterCallCount {
                    fail_after,
                    disposition,
                } if call_num >= fail_after => {
                    return Err(PlatformPathsError::from_member_source(
                        MemberSourceErrorParams {
                            disposition,
                            context: PlatformPathsFailureContext {
                                execution_key: Some(execution_key),
                                member: Some(member),
                                principal_form: Some(input_forms.holder_principal),
                                store_root: None,
                                failed_capability:
                                    PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
                                recovery_action:
                                    PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
                            },
                            source: Box::new(DummyHostError),
                        },
                    ));
                }
                DefectivePortMode::RefuseWhenCorrelationByteDiffers {
                    baseline_first_byte,
                    disposition,
                } if execution_key.correlation_id()[0] != baseline_first_byte => {
                    return Err(PlatformPathsError::from_member_source(
                        MemberSourceErrorParams {
                            disposition,
                            context: PlatformPathsFailureContext {
                                execution_key: Some(execution_key),
                                member: Some(member),
                                principal_form: Some(input_forms.holder_principal),
                                store_root: None,
                                failed_capability:
                                    PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
                                recovery_action:
                                    PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
                            },
                            source: Box::new(DummyHostError),
                        },
                    ));
                }
                DefectivePortMode::NonDeterministicRepeat
                | DefectivePortMode::CoincidingAcrossPrincipals
                | DefectivePortMode::CoincidingAcrossPermissionScopes
                | DefectivePortMode::RefuseAfterCallCount { .. }
                | DefectivePortMode::RefuseWhenCorrelationByteDiffers { .. }
                | DefectivePortMode::EmitWrongOutputForms => {}
            }

            let accepted_forms = match accept_platform_paths(
                &PlatformPathsAcceptanceDeps {},
                PlatformPathsAcceptanceParams {
                    declaration: declaration.clone(),
                    plan_parameters: params.plan_parameters,
                },
                PlatformPathsAcceptancePayload {
                    execution_scope: payload.execution_scope_kind(),
                    input_forms,
                },
            ) {
                Ok(forms) => forms,
                Err(refusal) => {
                    if let Some(expected_slot) = refusal.failed_slot() {
                        return Err(PlatformPathsError::from_pre_effect_refusal_with_recovery(
                            PreEffectRefusalRecoveryParams {
                                disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
                                context: PlatformPathsFailureContext {
                                    execution_key: Some(execution_key),
                                    member: Some(member),
                                    principal_form: Some(input_forms.holder_principal),
                                    store_root: None,
                                    failed_capability:
                                        PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
                                    recovery_action:
                                        PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
                                },
                                detail: NonReplayPlatformPathsRefusalDetail::ReceiptFormRefusal {
                                    expected_slot,
                                },
                                unconsumed_single_use_inputs:
                                    PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                            },
                        ));
                    }
                    return Err(
                        PlatformPathsError::from_pre_effect_member_source_with_recovery(
                            PreEffectMemberSourceRecoveryParams {
                                disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
                                context: PlatformPathsFailureContext {
                                    execution_key: Some(execution_key),
                                    member: Some(member),
                                    principal_form: Some(input_forms.holder_principal),
                                    store_root: None,
                                    failed_capability:
                                        PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                                    recovery_action:
                                        PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
                                },
                                source: Box::new(refusal),
                                unconsumed_single_use_inputs:
                                    PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                            },
                        ),
                    );
                }
            };

            let decoded = match payload.input().decode_receipt(
                crate::port::PlatformPathsDiscoveryInputReceiptParams {
                    accepted_forms: input_forms,
                },
            ) {
                Ok(view) => view,
                Err(product_err) => {
                    return Err(product_err.into_platform_paths_error(err_ctx));
                }
            };

            if matches!(mode, DefectivePortMode::EmitWrongOutputForms) {
                let wrong_principal = match accepted_forms.holder_principal() {
                    PrincipalIdFormDescriptor::EvmBytes20 => {
                        PrincipalIdFormDescriptor::ProtocolBytes64
                    }
                    PrincipalIdFormDescriptor::ProtocolBytes64 => {
                        PrincipalIdFormDescriptor::EvmBytes20
                    }
                };
                let wrong_forms = PlatformPathsOutputForms::from_uniform_slot_spec(
                    crate::declaration::UniformOutputFormsParams {
                        holder_principal: wrong_principal,
                        slot_spec: accepted_forms.slot_spec(),
                    },
                );
                return Self::build_bundle(wrong_forms, "w")
                    .map_err(|err| err.into_platform_paths_error(err_ctx));
            }

            let prefix = match mode {
                DefectivePortMode::NonDeterministicRepeat => format!("r{call_num}"),
                DefectivePortMode::CoincidingAcrossPrincipals => {
                    let scope_tag = match params.plan_parameters.permission_scope() {
                        PrincipalPermissionScope::HolderUserExclusive => "u",
                        PrincipalPermissionScope::ServicePrincipalExclusive => "s",
                    };
                    format!("same{scope_tag}")
                }
                DefectivePortMode::CoincidingAcrossPermissionScopes => {
                    let tag = match decoded.holder_principal {
                        protocol_products::deployment_identity::PrincipalIdView::EvmBytes20(v) => {
                            format!("e{:02x}{:02x}", v.bytes[0], v.bytes[1])
                        }
                        protocol_products::deployment_identity::PrincipalIdView::ProtocolBytes64(
                            v,
                        ) => format!("p{:02x}{:02x}", v.bytes[0], v.bytes[1]),
                    };
                    format!("both{tag}")
                }
                DefectivePortMode::RefuseAfterCallCount { .. }
                | DefectivePortMode::RefuseWhenCorrelationByteDiffers { .. } => {
                    let scope_tag = match params.plan_parameters.permission_scope() {
                        PrincipalPermissionScope::HolderUserExclusive => "u",
                        PrincipalPermissionScope::ServicePrincipalExclusive => "s",
                    };
                    let tag = match decoded.holder_principal {
                        protocol_products::deployment_identity::PrincipalIdView::EvmBytes20(v) => {
                            format!("e{:02x}{:02x}{:02x}", v.bytes[0], v.bytes[1], v.bytes[2])
                        }
                        protocol_products::deployment_identity::PrincipalIdView::ProtocolBytes64(
                            v,
                        ) => {
                            format!("p{:02x}{:02x}{:02x}", v.bytes[0], v.bytes[1], v.bytes[2])
                        }
                    };
                    format!("{scope_tag}{tag}")
                }
                DefectivePortMode::OuterRefusalWrongDisposition { .. }
                | DefectivePortMode::OuterRefusalMissingMemberSource { .. }
                | DefectivePortMode::OuterRefusalWrongContext { .. }
                | DefectivePortMode::OuterRefusalWrongAttribution { .. }
                | DefectivePortMode::OuterRefusalNonEmptySingleUse { .. }
                | DefectivePortMode::EmitWrongOutputForms => "u".to_owned(),
            };
            Self::build_bundle(accepted_forms, &prefix)
                .map_err(|err| err.into_platform_paths_error(err_ctx))
        })
    }
}
