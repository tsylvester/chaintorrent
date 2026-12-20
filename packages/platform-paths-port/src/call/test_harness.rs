//! Shared unit-test async polling helper and configurable in-memory `IPlatformPathsPort` harness for [`super`].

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
    PlatformPathsMemberDeclaration, PlatformPathsOutputForms, StoreRootSlotSpec,
    UniformOutputFormsParams, ValidatedStoreRootSlotSpecParams,
};
use crate::error::{
    NonReplayPlatformPathsRefusalDetail, PlatformPathsError, PlatformPathsFailedCapability,
    PlatformPathsFailureContext, PlatformPathsRecoveryAction, PreEffectMemberSourceRecoveryParams,
    PreEffectPlatformPathsDisposition, PreEffectRefusalRecoveryParams,
};
use crate::port::{
    DiscoveredPlatformPaths, DiscoveredPlatformPathsConstructorParamsOverrides, IPlatformPathsPort,
    PlatformPathsCallFuture, PlatformPathsDiscoveryInput, PlatformPathsDiscoveryInputReceiptParams,
    PlatformPathsPortParams, PlatformPathsPortPayload, ProductErrorToFamilyErrorParams,
    build_discovered_platform_paths,
};

pub(super) const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
pub(super) const fn assert_send<T: Send>() {}

pub(super) struct YieldOnce {
    pub(super) yielded: bool,
}

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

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

#[derive(Clone, Debug)]
pub(super) enum TestPortBehavior {
    Compliant,
    CompliantYieldOnce,
    AlwaysRefusePreEffect,
    EmitMismatchedOutputForms,
    IgnoreAcceptanceAndReturnValid,
    IgnoreMalformedAndReturnValid,
    WrongDispositionOnRefusal,
    OmitReceiptFormRefusalDetail,
    ReturnNonEmptySingleUseRecovery,
    ReturnCustomError(fn() -> PlatformPathsError),
}

pub(super) struct TestPlatformPathsPort {
    declaration: PlatformPathsMemberDeclaration,
    behavior: TestPortBehavior,
    call_count: AtomicUsize,
}

impl TestPlatformPathsPort {
    pub(super) fn new(
        declaration: PlatformPathsMemberDeclaration,
        behavior: TestPortBehavior,
    ) -> Self {
        Self {
            declaration,
            behavior,
            call_count: AtomicUsize::new(0_usize),
        }
    }

    pub(super) fn call_count(&self) -> usize {
        self.call_count.load(Ordering::SeqCst)
    }

    fn build_valid_output_for_forms(
        output_forms: PlatformPathsOutputForms,
    ) -> DiscoveredPlatformPaths {
        build_discovered_platform_paths(DiscoveredPlatformPathsConstructorParamsOverrides {
            output_forms: Some(output_forms),
            store_roots: None,
        })
    }

    fn build_mismatched_output(expected: &PlatformPathsOutputForms) -> DiscoveredPlatformPaths {
        let wrong_principal = match expected.holder_principal() {
            PrincipalIdFormDescriptor::EvmBytes20 => PrincipalIdFormDescriptor::ProtocolBytes64,
            PrincipalIdFormDescriptor::ProtocolBytes64 => PrincipalIdFormDescriptor::EvmBytes20,
        };
        let mismatched_forms =
            PlatformPathsOutputForms::from_uniform_slot_spec(UniformOutputFormsParams {
                holder_principal: wrong_principal,
                slot_spec: StoreRootSlotSpec::from_validated(ValidatedStoreRootSlotSpecParams {
                    path_syntax: expected.slot_spec().path_syntax(),
                    permission_scope: expected.slot_spec().permission_scope(),
                    path_byte_limit: expected.slot_spec().path_byte_limit(),
                }),
            });
        Self::build_valid_output_for_forms(mismatched_forms)
    }
}

impl IPlatformPathsPort for TestPlatformPathsPort {
    fn discover<'a>(
        &'a self,
        params: PlatformPathsPortParams,
        payload: PlatformPathsPortPayload,
    ) -> PlatformPathsCallFuture<'a> {
        self.call_count.fetch_add(1_usize, Ordering::SeqCst);
        let declaration = self.declaration.clone();
        let behavior = self.behavior.clone();
        Box::pin(async move {
            if let TestPortBehavior::CompliantYieldOnce = behavior {
                YieldOnce { yielded: false }.await;
            }
            if let TestPortBehavior::ReturnCustomError(make_err) = behavior {
                return Err(make_err());
            }
            let input_forms = payload.input_forms();
            if let TestPortBehavior::AlwaysRefusePreEffect = behavior {
                return Err(PlatformPathsError::from_pre_effect_refusal_with_recovery(
                    PreEffectRefusalRecoveryParams {
                        disposition: PreEffectPlatformPathsDisposition::PreEffectFailure,
                        context: PlatformPathsFailureContext {
                            execution_key: Some(payload.execution_key),
                            member: Some(declaration.member()),
                            principal_form: Some(input_forms.holder_principal),
                            store_root: None,
                            failed_capability:
                                PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
                            recovery_action: PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
                        },
                        detail: NonReplayPlatformPathsRefusalDetail::LiveLeaseConflict,
                        unconsumed_single_use_inputs:
                            PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                    },
                ));
            }
            if let TestPortBehavior::IgnoreAcceptanceAndReturnValid = behavior {
                let fallback_forms =
                    PlatformPathsOutputForms::from_uniform_slot_spec(UniformOutputFormsParams {
                        holder_principal: input_forms.holder_principal,
                        slot_spec: params.plan_parameters.to_store_root_slot_spec(),
                    });
                return Ok(Self::build_valid_output_for_forms(fallback_forms));
            }
            let accepted_output_forms = match accept_platform_paths(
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
                    if let TestPortBehavior::WrongDispositionOnRefusal = behavior {
                        return Err(PlatformPathsError::from_pre_effect_refusal_with_recovery(
                            PreEffectRefusalRecoveryParams {
                                disposition: PreEffectPlatformPathsDisposition::PreEffectFailure,
                                context: PlatformPathsFailureContext {
                                    execution_key: Some(payload.execution_key),
                                    member: Some(declaration.member()),
                                    principal_form: Some(input_forms.holder_principal),
                                    store_root: None,
                                    failed_capability:
                                        PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
                                    recovery_action:
                                        PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
                                },
                                detail: NonReplayPlatformPathsRefusalDetail::LiveLeaseConflict,
                                unconsumed_single_use_inputs:
                                    PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                            },
                        ));
                    }
                    if let TestPortBehavior::OmitReceiptFormRefusalDetail = behavior {
                        return Err(
                            PlatformPathsError::from_pre_effect_member_source_with_recovery(
                                PreEffectMemberSourceRecoveryParams {
                                    disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
                                    context: PlatformPathsFailureContext {
                                        execution_key: Some(payload.execution_key),
                                        member: Some(declaration.member()),
                                        principal_form: Some(input_forms.holder_principal),
                                        store_root: None,
                                        failed_capability:
                                            PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
                                        recovery_action:
                                            PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
                                    },
                                    source: Box::new(refusal),
                                    unconsumed_single_use_inputs:
                                        PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                                },
                            ),
                        );
                    }
                    let recovery =
                        if matches!(behavior, TestPortBehavior::ReturnNonEmptySingleUseRecovery) {
                            vec![build_single_use_wrapper(Default::default())]
                        } else {
                            PlatformPathsDiscoveryInput::empty_single_use_recovery()
                        };
                    if let Some(expected_slot) = refusal.failed_slot() {
                        return Err(PlatformPathsError::from_pre_effect_refusal_with_recovery(
                            PreEffectRefusalRecoveryParams {
                                disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
                                context: PlatformPathsFailureContext {
                                    execution_key: Some(payload.execution_key),
                                    member: Some(declaration.member()),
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
                                unconsumed_single_use_inputs: recovery,
                            },
                        ));
                    }
                    return Err(
                        PlatformPathsError::from_pre_effect_member_source_with_recovery(
                            PreEffectMemberSourceRecoveryParams {
                                disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
                                context: PlatformPathsFailureContext {
                                    execution_key: Some(payload.execution_key),
                                    member: Some(declaration.member()),
                                    principal_form: Some(input_forms.holder_principal),
                                    store_root: None,
                                    failed_capability:
                                        PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                                    recovery_action:
                                        PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
                                },
                                source: Box::new(refusal),
                                unconsumed_single_use_inputs: recovery,
                            },
                        ),
                    );
                }
            };

            if !matches!(behavior, TestPortBehavior::IgnoreMalformedAndReturnValid)
                && let Err(product_err) =
                    payload
                        .input()
                        .decode_receipt(PlatformPathsDiscoveryInputReceiptParams {
                            accepted_forms: input_forms,
                        })
            {
                if matches!(behavior, TestPortBehavior::ReturnNonEmptySingleUseRecovery) {
                    return Err(
                        PlatformPathsError::from_pre_effect_member_source_with_recovery(
                            PreEffectMemberSourceRecoveryParams {
                                disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
                                context: PlatformPathsFailureContext {
                                    execution_key: Some(payload.execution_key),
                                    member: Some(declaration.member()),
                                    principal_form: Some(input_forms.holder_principal),
                                    store_root: None,
                                    failed_capability:
                                        PlatformPathsFailedCapability::HolderPrincipalScope,
                                    recovery_action:
                                        PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
                                },
                                source: Box::new(product_err),
                                unconsumed_single_use_inputs: vec![build_single_use_wrapper(
                                    Default::default(),
                                )],
                            },
                        ),
                    );
                }
                return Err(product_err.into_platform_paths_error(
                    ProductErrorToFamilyErrorParams {
                        execution_key: Some(payload.execution_key),
                        member: Some(declaration.member()),
                        principal_form: Some(input_forms.holder_principal),
                    },
                ));
            }

            if matches!(behavior, TestPortBehavior::EmitMismatchedOutputForms) {
                return Ok(Self::build_mismatched_output(&accepted_output_forms));
            }
            Ok(Self::build_valid_output_for_forms(accepted_output_forms))
        })
    }
}
