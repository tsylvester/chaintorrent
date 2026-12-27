//! Deterministic in-memory port stubs (storage, platform, artifact, filesystem, lifecycle, credential store) for `host_provisioning` unit tests.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use artifact_verifier_port::declaration::build_artifact_verifier_output;
use artifact_verifier_port::error::{
    ArtifactVerifierError, PreEffectArtifactVerifierDisposition, PreEffectRefusalDetailErrorParams,
    RecoverableArtifactVerifierRefusalDetail, ValidatedArtifactVerifierErrorParams,
    ValidatedArtifactVerifierErrorSpec,
};
use artifact_verifier_port::port::{
    ArtifactVerifierCallFuture, ArtifactVerifierPortParams, ArtifactVerifierPortPayload,
    IArtifactVerifierPort,
};
use credential_store_port::declaration::CredentialStoreOperationKind;
use credential_store_port::error::{
    CredentialStoreError, CredentialStoreUnconsumedInputs, PreEffectCredentialStoreDisposition,
    PreEffectCredentialStoreRefusalDetail, PreEffectRefusalErrorParams,
};
use credential_store_port::port::{
    CredentialStoreCallFuture, CredentialStorePortParams, CredentialStorePortPayload,
    CredentialStoreSlotInspectFuture, CredentialStoreSlotInspectParams,
    CredentialStoreSlotInspectPayload, ICredentialStorePort, build_credential_store_output,
};
use filesystem_port::call::build_mock_filesystem_port;
use filesystem_port::error::{
    FilesystemDisposition, FilesystemError, FilesystemErrorCause, FilesystemErrorConstructorParams,
    FilesystemRefusalDetail, FilesystemStageErrorContext,
    FilesystemStageErrorContextConstructorParams, build_filesystem_error,
};
use filesystem_port::port::{
    FilesystemPortCallFuture, FilesystemPortCallParams, FilesystemPortCallPayload, IFilesystemPort,
};
use lifecycle_port::declaration::{
    LifecycleFamilyOutput, LifecycleLockOutcomeViewOverrides, LifecycleOutcomeFormDescriptor,
    LifecycleOutcomeProductConstructorParamsOverrides, LifecycleOutcomeView,
    LifecycleServiceOutcomeViewOverrides, build_lifecycle_lock_outcome_view,
    build_lifecycle_outcome_product, build_lifecycle_service_outcome_view,
};
use lifecycle_port::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePreCustodyDisposition, LifecycleReceiptSlot, LifecycleVerifiedPreCustodyRefusalDetail,
};
use lifecycle_port::port::{
    ILifecyclePort, LifecycleCallFuture, LifecyclePayload, LifecyclePortParams,
};
use platform_paths_port::declaration::{
    PlatformPathsIdentifier, PlatformPathsOutputForms, UniformOutputFormsParams,
};
use platform_paths_port::error::{
    PlatformPathsDisposition, PlatformPathsError, PlatformPathsFailedCapability,
    PlatformPathsFailureContext, PlatformPathsRecoveryAction, PlatformPathsRefusalDetail,
    RefusalDetailErrorParams,
};
use platform_paths_port::port::{
    DiscoveredPlatformPathsConstructorParamsOverrides, IPlatformPathsPort, PlatformPathsCallFuture,
    PlatformPathsPortParams, PlatformPathsPortPayload, build_discovered_platform_paths,
};
use storage_port::declaration::StorageIdentifier;
use storage_port::error::{
    EmptyStorageUnconsumedInputsParams, PreCustodyRefusalStorageErrorParams, StorageError,
    StoragePreCustodyDisposition, StorageRecoverableRefusalDetail, StorageUnconsumedInputs,
};
use storage_port::port::{
    IStoragePort, StorageCallFuture, StorageOutputOverrides, StoragePayload, StoragePortParams,
    build_storage_output,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StubOutcomeMode {
    Succeed,
    FailValueRefusal,
    FailPreEffect,
}

pub(super) struct StubPlatformPathsPort {
    pub(super) mode: StubOutcomeMode,
}

impl IPlatformPathsPort for StubPlatformPathsPort {
    fn discover<'a>(
        &'a self,
        params: PlatformPathsPortParams,
        payload: PlatformPathsPortPayload,
    ) -> PlatformPathsCallFuture<'a> {
        let mode = self.mode;
        Box::pin(async move {
            match mode {
                StubOutcomeMode::Succeed => {
                    let slot_spec = params.plan_parameters.to_store_root_slot_spec();
                    let principal_form = payload.input_forms().holder_principal;
                    let output_forms = PlatformPathsOutputForms::from_uniform_slot_spec(
                        UniformOutputFormsParams {
                            holder_principal: principal_form,
                            slot_spec,
                        },
                    );
                    Ok(build_discovered_platform_paths(
                        DiscoveredPlatformPathsConstructorParamsOverrides {
                            output_forms: Some(output_forms),
                            store_roots: None,
                        },
                    ))
                }
                StubOutcomeMode::FailValueRefusal | StubOutcomeMode::FailPreEffect => {
                    let disposition = match mode {
                        StubOutcomeMode::FailValueRefusal => PlatformPathsDisposition::ValueRefusal,
                        StubOutcomeMode::FailPreEffect | StubOutcomeMode::Succeed => {
                            PlatformPathsDisposition::PreEffectFailure
                        }
                    };
                    Err(PlatformPathsError::from_refusal_detail(
                        RefusalDetailErrorParams {
                            disposition,
                            context: PlatformPathsFailureContext {
                                execution_key: Some(payload.execution_key),
                                member: Some(PlatformPathsIdentifier::Linux),
                                principal_form: Some(payload.input_forms().holder_principal),
                                store_root: None,
                                failed_capability:
                                    PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
                                recovery_action:
                                    PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
                            },
                            detail: PlatformPathsRefusalDetail::LiveLeaseConflict,
                        },
                    ))
                }
            }
        })
    }
}

pub(super) struct StubArtifactVerifierPort {
    pub(super) mode: StubOutcomeMode,
    pub(super) calls: Arc<AtomicUsize>,
}

impl IArtifactVerifierPort for StubArtifactVerifierPort {
    fn verify_artifact<'a>(
        &'a self,
        _params: ArtifactVerifierPortParams,
        payload: ArtifactVerifierPortPayload,
    ) -> ArtifactVerifierCallFuture<'a> {
        let mode = self.mode;
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match mode {
                StubOutcomeMode::Succeed => Ok(build_artifact_verifier_output(Default::default())),
                StubOutcomeMode::FailValueRefusal | StubOutcomeMode::FailPreEffect => {
                    let disposition = match mode {
                        StubOutcomeMode::FailValueRefusal => {
                            PreEffectArtifactVerifierDisposition::ValueRefusal
                        }
                        StubOutcomeMode::FailPreEffect | StubOutcomeMode::Succeed => {
                            PreEffectArtifactVerifierDisposition::PreEffectFailure
                        }
                    };
                    Err(ArtifactVerifierError::from_validated(
                        ValidatedArtifactVerifierErrorParams {
                            spec: ValidatedArtifactVerifierErrorSpec::PreEffectRefusalDetail(
                                PreEffectRefusalDetailErrorParams {
                                    disposition,
                                    detail:
                                        RecoverableArtifactVerifierRefusalDetail::LiveLeaseConflict,
                                    unconsumed_single_use_ticket: payload.input.single_use_ticket,
                                },
                            ),
                        },
                    ))
                }
            }
        })
    }
}

pub(super) struct StubFilesystemPort {
    pub(super) mode: StubOutcomeMode,
    pub(super) calls: Arc<AtomicUsize>,
}

impl IFilesystemPort for StubFilesystemPort {
    fn invoke<'a>(
        &'a self,
        params: FilesystemPortCallParams,
        payload: FilesystemPortCallPayload,
    ) -> FilesystemPortCallFuture<'a> {
        let mode = self.mode;
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match mode {
                StubOutcomeMode::Succeed => {
                    let mock = build_mock_filesystem_port(Default::default());
                    mock.invoke(params, payload).await
                }
                StubOutcomeMode::FailValueRefusal | StubOutcomeMode::FailPreEffect => {
                    let disposition = match mode {
                        StubOutcomeMode::FailValueRefusal => FilesystemDisposition::ValueRefusal,
                        StubOutcomeMode::FailPreEffect | StubOutcomeMode::Succeed => {
                            FilesystemDisposition::PreEffectFailure
                        }
                    };
                    let ctx_res = FilesystemStageErrorContext::try_new(
                        FilesystemStageErrorContextConstructorParams {
                            holder_scope: params.plan_params.holder_scope(),
                            operation_kind: params.plan_params.operation_kind(),
                            optional_member_identifier: None,
                            optional_idempotency_key: Some(payload.idempotency_key),
                            optional_fencing_token: payload.optional_fencing_token,
                            optional_principal_id: None,
                            optional_merkle_root: None,
                        },
                    );
                    match ctx_res {
                        Ok(stage_context) => {
                            match FilesystemError::try_new(FilesystemErrorConstructorParams {
                                disposition,
                                stage_context,
                                cause: FilesystemErrorCause::RefusalDetail(
                                    FilesystemRefusalDetail::LiveLeaseConflict,
                                ),
                                optional_recovered_inputs: None,
                            }) {
                                Ok(err) => Err(err),
                                Err(_) => Err(build_filesystem_error(Default::default())),
                            }
                        }
                        Err(_) => Err(build_filesystem_error(Default::default())),
                    }
                }
            }
        })
    }
}

pub(super) struct StubStoragePort {
    pub(super) mode: StubOutcomeMode,
}

impl IStoragePort for StubStoragePort {
    fn invoke<'a>(
        &'a self,
        _params: StoragePortParams,
        _payload: StoragePayload,
    ) -> StorageCallFuture<'a> {
        let mode = self.mode;
        Box::pin(async move {
            match mode {
                StubOutcomeMode::Succeed => {
                    Ok(build_storage_output(StorageOutputOverrides::default()))
                }
                StubOutcomeMode::FailValueRefusal | StubOutcomeMode::FailPreEffect => {
                    let disposition = match mode {
                        StubOutcomeMode::FailValueRefusal => {
                            StoragePreCustodyDisposition::ValueRefusal
                        }
                        StubOutcomeMode::FailPreEffect | StubOutcomeMode::Succeed => {
                            StoragePreCustodyDisposition::PreEffectFailure
                        }
                    };
                    Err(StorageError::from_pre_custody_refusal(
                        PreCustodyRefusalStorageErrorParams {
                            disposition,
                            detail: StorageRecoverableRefusalDetail::UnselectedIdentifier {
                                identifier: StorageIdentifier::Redb,
                            },
                            context: None,
                            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                                EmptyStorageUnconsumedInputsParams,
                            ),
                        },
                    ))
                }
            }
        })
    }
}

pub(super) struct StubLifecyclePort {
    pub(super) mode: StubOutcomeMode,
    pub(super) calls: Arc<AtomicUsize>,
}

impl ILifecyclePort for StubLifecyclePort {
    fn invoke<'a>(
        &'a self,
        params: LifecyclePortParams,
        _payload: LifecyclePayload,
    ) -> LifecycleCallFuture<'a> {
        let mode = self.mode;
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match mode {
                StubOutcomeMode::Succeed => {
                    let expected_form = params.plan_params.computed_outcome_form();
                    let outcome_view = match expected_form {
                        LifecycleOutcomeFormDescriptor::ServiceOutcome {
                            host_platform,
                            privilege_scope,
                            lock_scope,
                            binary_root_codec,
                            provisional,
                            ..
                        } => LifecycleOutcomeView::ServiceOutcome(
                            build_lifecycle_service_outcome_view(
                                LifecycleServiceOutcomeViewOverrides {
                                    host_platform: Some(host_platform),
                                    privilege_scope: Some(privilege_scope),
                                    lock_scope: Some(lock_scope),
                                    provisional: Some(provisional),
                                    binary_root_codec: Some(binary_root_codec),
                                    ..Default::default()
                                },
                            ),
                        ),
                        LifecycleOutcomeFormDescriptor::LockOutcome {
                            host_platform,
                            privilege_scope,
                            lock_scope,
                            provisional,
                            ..
                        } => LifecycleOutcomeView::LockOutcome(build_lifecycle_lock_outcome_view(
                            LifecycleLockOutcomeViewOverrides {
                                host_platform: Some(host_platform),
                                privilege_scope: Some(privilege_scope),
                                lock_scope: Some(lock_scope),
                                provisional: Some(provisional),
                                ..Default::default()
                            },
                        )),
                    };
                    let outcome = build_lifecycle_outcome_product(
                        LifecycleOutcomeProductConstructorParamsOverrides {
                            form_descriptor: Some(expected_form),
                            view: Some(outcome_view),
                        },
                    );
                    Ok(LifecycleFamilyOutput { outcome })
                }
                StubOutcomeMode::FailValueRefusal | StubOutcomeMode::FailPreEffect => {
                    let disposition = match mode {
                        StubOutcomeMode::FailValueRefusal => {
                            LifecyclePreCustodyDisposition::ValueRefusal
                        }
                        StubOutcomeMode::FailPreEffect | StubOutcomeMode::Succeed => {
                            LifecyclePreCustodyDisposition::PreEffectFailure
                        }
                    };
                    Err(LifecycleError::new(LifecycleErrorVerifiedParams {
                        spec: LifecycleErrorSpec::PreCustodyRefusal {
                            disposition,
                            detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                                expected_slot: LifecycleReceiptSlot::Command,
                            },
                            unconsumed_authorization: None,
                        },
                    }))
                }
            }
        })
    }
}

pub(super) struct StubCredentialStorePort {
    pub(super) mode: StubOutcomeMode,
    pub(super) calls: Arc<AtomicUsize>,
}

impl ICredentialStorePort for StubCredentialStorePort {
    fn invoke<'a>(
        &'a self,
        params: CredentialStorePortParams,
        payload: CredentialStorePortPayload,
    ) -> CredentialStoreCallFuture<'a> {
        let mode = self.mode;
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match mode {
                StubOutcomeMode::Succeed => Ok(build_credential_store_output(Default::default())),
                StubOutcomeMode::FailValueRefusal | StubOutcomeMode::FailPreEffect => {
                    let disposition = match mode {
                        StubOutcomeMode::FailValueRefusal => {
                            PreEffectCredentialStoreDisposition::ValueRefusal
                        }
                        StubOutcomeMode::FailPreEffect | StubOutcomeMode::Succeed => {
                            PreEffectCredentialStoreDisposition::PreEffectFailure
                        }
                    };
                    Err(CredentialStoreError::new_pre_effect_refusal(
                        PreEffectRefusalErrorParams {
                            disposition,
                            operation_kind: params.stage_plan_params.operation_kind(),
                            detail: PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
                            unconsumed_inputs: payload.into_unconsumed_inputs(),
                        },
                    ))
                }
            }
        })
    }

    fn inspect_slot<'a>(
        &'a self,
        _params: CredentialStoreSlotInspectParams,
        _payload: CredentialStoreSlotInspectPayload,
    ) -> CredentialStoreSlotInspectFuture<'a> {
        Box::pin(async move {
            Err(CredentialStoreError::new_pre_effect_refusal(
                PreEffectRefusalErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                    operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                    detail: PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                },
            ))
        })
    }
}
