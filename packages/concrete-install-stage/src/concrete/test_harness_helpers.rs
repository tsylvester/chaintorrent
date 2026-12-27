//! Reusable async runner, cipher/custody/identity port stubs, and payload fixture helpers for `concrete` unit tests.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use at_rest_cipher_port::call::{
    AtRestCipherCallParams, AtRestCipherCallParamsOverrides, build_at_rest_cipher_call_params,
};
use at_rest_cipher_port::declaration::{
    AtRestCipherOperation, AtRestCipherPlanParamsOverrides, AtRestContextFormDescriptor,
    AtRestCustodyPurpose, AtRestInputSlotForms, AtRestPlaintextFormDescriptor,
    AtRestRecoverableInput, AtRestSealInputSlotsOverrides, build_at_rest_cipher_plan_params,
    build_at_rest_seal_input_slots,
};
use at_rest_cipher_port::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestLiveRefusalDetail, AtRestPreEffectDisposition,
};
use at_rest_cipher_port::port::{
    AtRestCipherCallFuture, AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherPayload,
    AtRestCipherPortParams, IAtRestCipherPort,
};
use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingToken,
    build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use custody_port::declaration::{
    CustodyIdentifier, CustodyMemberDeclarationOverrides, build_custody_member_declaration,
};
use custody_port::error::{CustodyErrorOverrides, build_custody_error};
use custody_port::port::{CustodyCallFuture, CustodyPortParams, CustodyPortPayload, ICustodyPort};
use custody_port::reconcile::{
    CustodyReconcileDeps, CustodyReconcileMember, CustodyReconcileMemberMap,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
};
use identity_port::declaration::{IdentityCallPayload, IdentityPortParams};
use identity_port::error::{IdentityRecoverableRefusalErrorParamsOverrides, build_identity_error};
use identity_port::port::{IIdentityPort, IdentityPortCallFuture};
use install_stage_port::declaration::{
    FirstRunClosureDisclosure, InstallConsentFormDescriptorOverrides, InstallConsentItem,
    InstallOperatingMode, InstallStagePlanParamsOverrides, RedirectConsentDecision,
    RedirectFormDescriptor, build_install_consent_form_descriptor, build_install_stage_plan_params,
};
use install_stage_port::port::{
    ConsentRecordInput, ConsentRecordInputOverrides, InstallStageCallFuture, InstallStageInput,
    InstallStageInputOverrides, InstallStageInvocationEnvelope, InstallStagePortParams,
    InstallStagePortPayload, InstallStagePortPayloadOverrides, InstallStagePortResult,
    RedirectConfigInputOverrides, build_consent_record_input, build_install_stage_input,
    build_install_stage_port_payload, build_redirect_config_input,
};
use payment_port::declaration::{
    PaymentCallPayload, PaymentIdentifier, PaymentLockStatusQuery, build_payment_member_declaration,
};
use payment_port::error::build_payment_refusal_error;
use payment_port::port::{
    IPaymentPort, PaymentPortInvokeFuture, PaymentPortLockStatusFuture, PaymentPortParams,
};
use payment_port::reconcile::{
    PaymentReconcileDeps, PaymentReconcileMemberMap, PaymentReconcileRegisteredMember,
};
use seed_host_port::declaration::{SeedHostIdentifier, build_seed_host_declaration};
use seed_host_port::error::{
    SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause, SeedHostPreEffectDisposition,
    SeedHostPreEffectRefusal,
};
use seed_host_port::port::{
    ISeedHostPort, SeedHostPortFuture, SeedHostPortParams, SeedHostPortPayload,
};
use seed_host_port::reconcile::{
    SeedHostReconcileDeps, SeedHostReconcileMemberMap, SeedHostReconcileRegisteredMember,
};
use submission_port::declaration::{SubmissionIdentifier, build_submission_member_declaration};
use submission_port::error::build_submission_error;
use submission_port::port::{
    ISubmissionPort, SubmissionPortFuture, SubmissionPortParams, SubmissionPortPayload,
};
use submission_port::reconcile::{
    SubmissionReconcileDeps, SubmissionReconcileMemberMap, SubmissionReconcileRegisteredMember,
};

pub(super) fn run_stage_future(
    future: InstallStageCallFuture<'_>,
) -> Result<InstallStagePortResult, std::io::Error> {
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    Ok(runtime.block_on(future))
}

pub(super) struct FailingAtRestCipherPort;

impl IAtRestCipherPort for FailingAtRestCipherPort {
    fn invoke<'a>(
        &'a self,
        _params: AtRestCipherPortParams,
        payload: AtRestCipherPayload,
    ) -> AtRestCipherCallFuture<'a> {
        Box::pin(async move {
            let recoverable = match payload.envelope {
                AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(seal)) => {
                    Some(AtRestRecoverableInput::CustodySubject(seal.subject))
                }
                AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Open(_))
                | AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Erase(_))
                | AtRestCipherInvocationEnvelope::ResumeByKey => None,
            };
            Err(AtRestCipherError::new(AtRestCipherErrorNewParams {
                operation: AtRestCipherOperation::Seal,
                failure: AtRestCipherTypedFailure::PreEffectRefusal {
                    disposition: AtRestPreEffectDisposition::PreEffectFailure,
                    detail: AtRestLiveRefusalDetail::LiveLeaseConflict,
                    recoverable_input: recoverable,
                },
            }))
        })
    }
}

pub(super) struct FailingCustodyPort {
    pub(super) calls: Arc<AtomicUsize>,
}

impl ICustodyPort for FailingCustodyPort {
    fn invoke<'a>(
        &'a self,
        _params: CustodyPortParams,
        _payload: CustodyPortPayload,
    ) -> CustodyCallFuture<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { Err(build_custody_error(CustodyErrorOverrides::default())) })
    }
}

pub(super) struct FailingIdentityPort {
    pub(super) calls: Arc<AtomicUsize>,
}

impl IIdentityPort for FailingIdentityPort {
    fn invoke<'a>(
        &'a self,
        _params: IdentityPortParams,
        _payload: IdentityCallPayload,
    ) -> IdentityPortCallFuture<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            Err(build_identity_error(
                IdentityRecoverableRefusalErrorParamsOverrides {
                    unconsumed_single_use_inputs: Some(Vec::new()),
                    ..Default::default()
                },
            ))
        })
    }
}

pub(super) fn full_networked_consent(
    redirect_decision: RedirectConsentDecision,
) -> ConsentRecordInput {
    let mut item_decisions = BTreeMap::new();
    let _ = item_decisions.insert(
        InstallConsentItem::OsPermissionOrFirewall,
        RedirectConsentDecision::Accepted,
    );
    let _ = item_decisions.insert(
        InstallConsentItem::PackageManagerRedirect,
        redirect_decision,
    );
    let _ = item_decisions.insert(
        InstallConsentItem::AutomaticGrantRequests,
        RedirectConsentDecision::Accepted,
    );
    let _ = item_decisions.insert(
        InstallConsentItem::CiphertextPrefetch,
        RedirectConsentDecision::Declined,
    );
    let _ = item_decisions.insert(
        InstallConsentItem::CustodyUserPresence,
        RedirectConsentDecision::Accepted,
    );
    let _ = item_decisions.insert(
        InstallConsentItem::RecoveryConfirmation,
        RedirectConsentDecision::Accepted,
    );
    build_consent_record_input(ConsentRecordInputOverrides {
        form: Some(build_install_consent_form_descriptor(
            InstallConsentFormDescriptorOverrides {
                operating_mode: Some(InstallOperatingMode::FullNetworked),
                item_decisions: Some(item_decisions),
                closure_disclosure: Some(
                    FirstRunClosureDisclosure::DisclosedDiskAndBandwidthDoubling,
                ),
            },
        )),
        recorded_at_unix_millis: None,
        interaction_trace: None,
    })
}

pub(super) fn cache_only_consent() -> ConsentRecordInput {
    let mut item_decisions = BTreeMap::new();
    let _ = item_decisions.insert(
        InstallConsentItem::OsPermissionOrFirewall,
        RedirectConsentDecision::Accepted,
    );
    let _ = item_decisions.insert(
        InstallConsentItem::PackageManagerRedirect,
        RedirectConsentDecision::Declined,
    );
    build_consent_record_input(ConsentRecordInputOverrides {
        form: Some(build_install_consent_form_descriptor(
            InstallConsentFormDescriptorOverrides {
                operating_mode: Some(InstallOperatingMode::CacheOnly),
                item_decisions: Some(item_decisions),
                closure_disclosure: Some(FirstRunClosureDisclosure::NotApplicableCacheOnly),
            },
        )),
        recorded_at_unix_millis: None,
        interaction_trace: None,
    })
}

pub(super) fn clean_install_port_params(
    overrides: InstallStagePlanParamsOverrides,
) -> InstallStagePortParams {
    InstallStagePortParams {
        plan_params: build_install_stage_plan_params(overrides),
    }
}

pub(super) fn clean_install_payload(
    overrides: InstallStageInputOverrides,
) -> InstallStagePortPayload {
    let consent_record = overrides.consent_record.or_else(|| {
        Some(Some(full_networked_consent(
            RedirectConsentDecision::Accepted,
        )))
    });
    let input: InstallStageInput = build_install_stage_input(InstallStageInputOverrides {
        consent_record,
        ..overrides
    });
    build_install_stage_port_payload(InstallStagePortPayloadOverrides {
        idempotency_key: None,
        reclaimed_fencing_token: None,
        envelope: Some(InstallStageInvocationEnvelope::Fresh(Box::new(input))),
    })
}

pub(super) fn cache_only_payload() -> InstallStagePortPayload {
    let input = build_install_stage_input(InstallStageInputOverrides {
        consent_record: Some(Some(cache_only_consent())),
        redirect_config: Some(Some(build_redirect_config_input(
            RedirectConfigInputOverrides {
                form: Some(RedirectFormDescriptor::DeclinedNoMutation),
                ..Default::default()
            },
        ))),
        onboarding_secret: Some(None),
        ..Default::default()
    });
    build_install_stage_port_payload(InstallStagePortPayloadOverrides {
        idempotency_key: None,
        reclaimed_fencing_token: None,
        envelope: Some(InstallStageInvocationEnvelope::Fresh(Box::new(input))),
    })
}

pub(super) fn resume_payload(reclaimed_token: Option<FencingToken>) -> InstallStagePortPayload {
    let key: ExecutionStageIdempotencyKey = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            ..Default::default()
        },
    );
    InstallStagePortPayload {
        idempotency_key: key,
        reclaimed_fencing_token: reclaimed_token,
        envelope: InstallStageInvocationEnvelope::ResumeByKey,
    }
}

pub(super) fn onboarding_wrapper_bytes(len: usize) -> SingleUseWrapper {
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length: len,
            },
        }),
        material: None,
    })
}

pub(super) fn build_custom_store_call_params(
    lease_duration_millis: u64,
    primary_table: IdempotencyRecordTableKind,
    primary_operation: IdempotencyStoreOperationKind,
    additional_operations: BTreeSet<IdempotencyStoreOperationKind>,
) -> IdempotencyStoreCallParams {
    let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
        namespace: "install.coordinator.test".to_owned(),
    })
    .unwrap_or_else(|_| {
        idempotency_store_port::declaration::build_idempotency_namespace(Default::default())
    });
    let timing_policy = RetentionAndLeasePolicy::try_new(
        RetentionAndLeasePolicyConstructorParams {
            lease_duration_millis,
            retention_duration_millis: 600_000_u64.max(lease_duration_millis),
        },
    )
    .unwrap_or_else(|_| {
        idempotency_store_port::declaration::build_retention_and_lease_policy(Default::default())
    });
    IdempotencyStoreCallParams {
        identifier: IdempotencyStoreIdentifier::Redb,
        plan_params: IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
            namespace,
            timing_policy,
            primary_table,
            additional_tables: BTreeSet::new(),
            primary_operation,
            additional_operations,
        }),
    }
}

pub(super) fn build_test_at_rest_cipher_params() -> AtRestCipherCallParams {
    let plan_params = build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
        operation: Some(AtRestCipherOperation::Seal),
        purpose: Some(AtRestCustodyPurpose::InFlightLease),
        device_role: Some(None),
        ..Default::default()
    });
    let seal_slots = build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides {
        plaintext_form: Some(AtRestPlaintextFormDescriptor::SingleUseBuffer {
            single_use_form: SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: 64,
                },
            },
        }),
        context_form: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
        pairwise_session_key_form: Some(None),
    });
    build_at_rest_cipher_call_params(AtRestCipherCallParamsOverrides {
        plan_params: Some(plan_params),
        expected_input_slots: Some(AtRestInputSlotForms::Seal(seal_slots)),
        ..Default::default()
    })
}

struct StubPaymentPort;

impl IPaymentPort for StubPaymentPort {
    fn invoke<'a>(
        &'a self,
        _params: PaymentPortParams,
        _payload: PaymentCallPayload,
    ) -> PaymentPortInvokeFuture<'a> {
        Box::pin(async move { Err(build_payment_refusal_error(Default::default())) })
    }

    fn inspect_lock_status<'a>(
        &'a self,
        _params: PaymentPortParams,
        _payload: PaymentLockStatusQuery,
    ) -> PaymentPortLockStatusFuture<'a> {
        Box::pin(async move { Err(build_payment_refusal_error(Default::default())) })
    }
}

struct StubSubmissionPort;

impl ISubmissionPort for StubSubmissionPort {
    fn invoke<'a>(
        &'a self,
        _params: SubmissionPortParams,
        _payload: SubmissionPortPayload,
    ) -> SubmissionPortFuture<'a> {
        Box::pin(async move { Err(build_submission_error(Default::default())) })
    }
}

struct StubSeedHostPort;

impl ISeedHostPort for StubSeedHostPort {
    fn invoke<'a>(
        &'a self,
        params: SeedHostPortParams,
        payload: SeedHostPortPayload,
    ) -> SeedHostPortFuture<'a> {
        Box::pin(async move {
            Err(SeedHostError::new(SeedHostErrorParams {
                operation: Some(params.plan_params.operation()),
                cause: SeedHostInfallibleCause::PreEffectRefusal {
                    disposition: SeedHostPreEffectDisposition::ValueRefusal,
                    member_id: Some(SeedHostIdentifier::Owned),
                    refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound {
                        stage_key: payload.idempotency_key,
                    },
                    unconsumed_single_use_ticket: None,
                },
            }))
        })
    }
}

pub(super) fn build_populated_custody_reconcile_deps(
    idempotency_store: IdempotencyStoreCallDeps,
) -> CustodyReconcileDeps {
    let mut custody_members = CustodyReconcileMemberMap::new();
    let _ = custody_members.insert(
        CustodyIdentifier::Keyring,
        CustodyReconcileMember {
            declaration: build_custody_member_declaration(
                CustodyMemberDeclarationOverrides::default(),
            ),
            port: Arc::new(FailingCustodyPort {
                calls: Arc::new(AtomicUsize::new(0)),
            }),
        },
    );
    CustodyReconcileDeps {
        custody_members,
        idempotency_store,
    }
}

pub(super) fn build_populated_payment_reconcile_deps(
    idempotency_store: IdempotencyStoreCallDeps,
) -> PaymentReconcileDeps {
    let mut payment_members = PaymentReconcileMemberMap::new();
    let _ = payment_members.insert(
        PaymentIdentifier::Native,
        PaymentReconcileRegisteredMember {
            declaration: build_payment_member_declaration(Default::default()),
            port: Arc::new(StubPaymentPort),
        },
    );
    PaymentReconcileDeps {
        payment_members,
        idempotency_store,
    }
}

pub(super) fn build_populated_submission_reconcile_deps(
    idempotency_store_deps: IdempotencyStoreCallDeps,
) -> SubmissionReconcileDeps {
    let mut submission_members = SubmissionReconcileMemberMap::new();
    let _ = submission_members.insert(
        SubmissionIdentifier::SelfFunded,
        SubmissionReconcileRegisteredMember {
            declaration: build_submission_member_declaration(Default::default()),
            port: Arc::new(StubSubmissionPort),
        },
    );
    SubmissionReconcileDeps {
        submission_members,
        idempotency_store_deps,
    }
}

pub(super) fn build_populated_seed_host_reconcile_deps(
    idempotency_store: IdempotencyStoreCallDeps,
) -> SeedHostReconcileDeps {
    let mut seed_hosts = SeedHostReconcileMemberMap::new();
    let _ = seed_hosts.insert(
        SeedHostIdentifier::Owned,
        SeedHostReconcileRegisteredMember {
            declaration: build_seed_host_declaration(Default::default()),
            port: Arc::new(StubSeedHostPort),
        },
    );
    SeedHostReconcileDeps {
        idempotency_store,
        seed_hosts,
    }
}
