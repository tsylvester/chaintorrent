//! Unit tests for `test-support` builders, descriptor-only `Debug` redaction on [`super::LifecyclePayload`], and the shared [`super::ILifecyclePort`] test probe (`SI-06`, `IC-03`).

use std::collections::{BTreeSet, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};

use crate::declaration::{
    LifecycleAuthorizationReceiptParams, LifecycleAuthorizationViewOverrides,
    LifecycleCommandProductReceiptParams, LifecycleCommandView, LifecycleExpectedCommandRelation,
    LifecycleFamilyInput, LifecycleFamilyInputOverrides, LifecycleFamilyOutput,
    LifecycleInspectionOperation, LifecycleInvocationEnvelope, LifecycleLockOutcomeViewOverrides,
    LifecycleLockStatus, LifecycleOperationKind, LifecycleOutcomeProduct,
    LifecycleOutcomeProductConstructorParams, LifecycleOutcomeView,
    LifecyclePrimaryMutationOperation, LifecycleSagaCompletionOperation,
    LifecycleServiceOutcomeViewOverrides, LifecycleServiceRegistrationState,
    LifecycleServiceRuntimeState, LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
    LifecycleStagePlanVerifiedParamsOverrides,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides,
    SingleUseLifecycleAuthorizationProduct, build_lifecycle_authorization_view,
    build_lifecycle_family_input, build_lifecycle_lock_outcome_view,
    build_lifecycle_outcome_product, build_lifecycle_service_outcome_view,
    build_lifecycle_stage_plan_params, build_single_use_lifecycle_authorization_product,
};
use crate::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePreCustodyDisposition, LifecycleReceiptSlot, LifecycleVerifiedPreCustodyRefusalDetail,
    SampleLifecycleMemberError,
};

use super::{
    ILifecyclePort, LifecycleCallFuture, LifecyclePayload, LifecyclePayloadOverrides,
    LifecyclePortParams, LifecyclePortParamsOverrides, LifecyclePortReturn,
    build_lifecycle_payload, build_lifecycle_port_params,
};

const TEST_OBSERVED_AT_UNIX_MILLIS: u64 = 1_700_000_005_000;

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn pre_custody_receipt_form_refusal(
    disposition: LifecyclePreCustodyDisposition,
    expected_slot: LifecycleReceiptSlot,
    unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
) -> LifecycleError {
    LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyRefusal {
            disposition,
            detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal { expected_slot },
            unconsumed_authorization,
        },
    })
}

fn pre_custody_member_source_error<E: std::error::Error + Send + Sync + 'static>(
    disposition: LifecyclePreCustodyDisposition,
    member_source: E,
    unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
) -> LifecycleError {
    LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyMemberSource {
            disposition,
            member_source: Box::new(member_source),
            unconsumed_authorization,
        },
    })
}

pub(super) fn poll_ready(
    mut future: LifecycleCallFuture<'_>,
) -> Result<LifecyclePortReturn, &'static str> {
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(result) => Ok(result),
        Poll::Pending => Err("in-memory lifecycle port future unexpectedly pending"),
    }
}

#[derive(Clone, Copy)]
pub(super) enum ProbePortMode {
    Execute,
    PreEffectMemberFailure(SampleLifecycleMemberError),
}

pub(super) struct ProbeLifecyclePort {
    observed_at_unix_millis: u64,
    mode: ProbePortMode,
    committed_authorizations: AtomicUsize,
}

impl ProbeLifecyclePort {
    pub(super) fn new(mode: ProbePortMode) -> Self {
        Self {
            observed_at_unix_millis: TEST_OBSERVED_AT_UNIX_MILLIS,
            mode,
            committed_authorizations: AtomicUsize::new(0),
        }
    }

    pub(super) fn committed_count(&self) -> usize {
        self.committed_authorizations.load(Ordering::SeqCst)
    }
}

impl ILifecyclePort for ProbeLifecyclePort {
    fn invoke<'a>(
        &'a self,
        params: LifecyclePortParams,
        payload: LifecyclePayload,
    ) -> LifecycleCallFuture<'a> {
        Box::pin(async move {
            let LifecyclePayload {
                idempotency_key,
                envelope,
            } = payload;

            if let ProbePortMode::PreEffectMemberFailure(member_err) = self.mode {
                let unconsumed_authorization = match envelope {
                    LifecycleInvocationEnvelope::Fresh(input) => input.authorization,
                    LifecycleInvocationEnvelope::ResumeByKey => None,
                };
                return Err(pre_custody_member_source_error(
                    LifecyclePreCustodyDisposition::PreEffectFailure,
                    member_err,
                    unconsumed_authorization,
                ));
            }

            let expected_scope_matches = match params.plan_params.operation() {
                LifecycleOperationKind::FinalizeService => {
                    idempotency_key.execution_scope_kind()
                        == ExecutionIdempotencyScopeKind::SagaFinalizer
                }
                LifecycleOperationKind::CompensateService => {
                    idempotency_key.execution_scope_kind()
                        == ExecutionIdempotencyScopeKind::SagaCompensation
                }
                LifecycleOperationKind::AcquireLock
                | LifecycleOperationKind::ReleaseLock
                | LifecycleOperationKind::InspectLock
                | LifecycleOperationKind::InstallService
                | LifecycleOperationKind::StartService
                | LifecycleOperationKind::StopService
                | LifecycleOperationKind::RestartService
                | LifecycleOperationKind::EnableService
                | LifecycleOperationKind::InspectService
                | LifecycleOperationKind::RemoveService => matches!(
                    idempotency_key.execution_scope_kind(),
                    ExecutionIdempotencyScopeKind::StageExecution
                        | ExecutionIdempotencyScopeKind::InnerFamilyCall
                ),
            };

            if !expected_scope_matches {
                let unconsumed_authorization = match envelope {
                    LifecycleInvocationEnvelope::Fresh(input) => input.authorization,
                    LifecycleInvocationEnvelope::ResumeByKey => None,
                };
                return Err(pre_custody_receipt_form_refusal(
                    LifecyclePreCustodyDisposition::ValueRefusal,
                    LifecycleReceiptSlot::Command,
                    unconsumed_authorization,
                ));
            }

            let outcome_form = params.plan_params.computed_outcome_form();
            match envelope {
                LifecycleInvocationEnvelope::ResumeByKey => {
                    if !params.plan_params.is_irreversible_effect() {
                        return Err(pre_custody_receipt_form_refusal(
                            LifecyclePreCustodyDisposition::ValueRefusal,
                            LifecycleReceiptSlot::Command,
                            None,
                        ));
                    }
                    let outcome = build_lifecycle_outcome_product(
                        crate::declaration::LifecycleOutcomeProductConstructorParamsOverrides {
                            form_descriptor: Some(outcome_form),
                            view: Some(LifecycleOutcomeView::ServiceOutcome(
                                build_lifecycle_service_outcome_view(
                                    LifecycleServiceOutcomeViewOverrides {
                                        host_platform: Some(params.plan_params.host_platform()),
                                        privilege_scope: Some(params.plan_params.privilege_scope()),
                                        lock_scope: Some(params.plan_params.lock_scope()),
                                        provisional: Some(false),
                                        binary_root_codec: Some(
                                            params.plan_params.binary_root_codec(),
                                        ),
                                        registration_state: Some(
                                            LifecycleServiceRegistrationState::InstalledEnabled,
                                        ),
                                        runtime_state: Some(LifecycleServiceRuntimeState::Running),
                                        observed_at_unix_millis: Some(self.observed_at_unix_millis),
                                        ..LifecycleServiceOutcomeViewOverrides::default()
                                    },
                                ),
                            )),
                        },
                    );
                    Ok(LifecycleFamilyOutput { outcome })
                }
                LifecycleInvocationEnvelope::Fresh(input) => {
                    if input.input_forms() != params.plan_params.expected_input_forms() {
                        return Err(pre_custody_receipt_form_refusal(
                            LifecyclePreCustodyDisposition::ValueRefusal,
                            LifecycleReceiptSlot::Command,
                            input.authorization,
                        ));
                    }
                    let LifecycleFamilyInput {
                        command,
                        authorization,
                    } = input;
                    let cmd_view =
                        match command.decode_receipt(LifecycleCommandProductReceiptParams {
                            accepted_form: params.plan_params.expected_command_form(),
                        }) {
                            Ok(view) => view,
                            Err(err) => {
                                return Err(pre_custody_member_source_error(
                                    LifecyclePreCustodyDisposition::ValueRefusal,
                                    err,
                                    authorization,
                                ));
                            }
                        };
                    if let Some(auth) = authorization {
                        if let Err(err) = auth.decode_receipt(LifecycleAuthorizationReceiptParams {
                            accepted_form: auth.form_descriptor(),
                            expected_command: Some(LifecycleExpectedCommandRelation {
                                command: &command,
                                accepted_command_form: params.plan_params.expected_command_form(),
                            }),
                        }) {
                            return Err(pre_custody_member_source_error(
                                LifecyclePreCustodyDisposition::ValueRefusal,
                                err,
                                Some(auth),
                            ));
                        }
                        match auth.commit(SingleUseCommitParams {
                            mode: SingleUseCommitMode::DurableStoreCustody,
                        }) {
                            Ok(_committed) => {
                                self.committed_authorizations.fetch_add(1, Ordering::SeqCst);
                            }
                            Err(commit_err) => {
                                return Err(pre_custody_receipt_form_refusal(
                                    LifecyclePreCustodyDisposition::PreEffectFailure,
                                    LifecycleReceiptSlot::Authorization,
                                    Some(commit_err.into_unconsumed()),
                                ));
                            }
                        }
                    }

                    let outcome_view = match cmd_view {
                        LifecycleCommandView::SingleInstanceLock(lock_cmd) => {
                            LifecycleOutcomeView::LockOutcome(build_lifecycle_lock_outcome_view(
                                LifecycleLockOutcomeViewOverrides {
                                    host_platform: Some(lock_cmd.host_platform),
                                    privilege_scope: Some(lock_cmd.privilege_scope),
                                    lock_scope: Some(lock_cmd.lock_scope),
                                    provisional: Some(false),
                                    owner_principal: Some(lock_cmd.owner_principal),
                                    service_unit_id: Some(lock_cmd.service_unit_id),
                                    lock_status: Some(LifecycleLockStatus::HeldByCaller),
                                    fencing_token: Some(lock_cmd.fencing_token),
                                    observed_at_unix_millis: Some(self.observed_at_unix_millis),
                                },
                            ))
                        }
                        LifecycleCommandView::DaemonService(service_cmd) => {
                            let provisional = matches!(
                                outcome_form,
                                crate::declaration::LifecycleOutcomeFormDescriptor::ServiceOutcome {
                                    provisional: true,
                                    ..
                                }
                            );
                            let registration_state = if provisional {
                                LifecycleServiceRegistrationState::ProvisionalPendingFinalize
                            } else {
                                LifecycleServiceRegistrationState::InstalledEnabled
                            };
                            LifecycleOutcomeView::ServiceOutcome(
                                build_lifecycle_service_outcome_view(
                                    LifecycleServiceOutcomeViewOverrides {
                                        host_platform: Some(service_cmd.host_platform),
                                        privilege_scope: Some(service_cmd.privilege_scope),
                                        lock_scope: Some(service_cmd.lock_scope),
                                        provisional: Some(provisional),
                                        owner_principal: Some(service_cmd.owner_principal),
                                        service_unit_id: Some(service_cmd.service_unit_id),
                                        compatibility_suite_id: Some(
                                            service_cmd.compatibility_suite_id,
                                        ),
                                        binary_root_codec: Some(
                                            params.plan_params.binary_root_codec(),
                                        ),
                                        registration_state: Some(registration_state),
                                        runtime_state: Some(if provisional {
                                            LifecycleServiceRuntimeState::Stopped
                                        } else {
                                            LifecycleServiceRuntimeState::Running
                                        }),
                                        restart_policy: Some(service_cmd.restart_policy),
                                        active_binary_commitment: Some(Some(
                                            service_cmd.binary_commitment,
                                        )),
                                        fencing_token: Some(service_cmd.fencing_token),
                                        observed_at_unix_millis: Some(self.observed_at_unix_millis),
                                    },
                                ),
                            )
                        }
                    };
                    let outcome = LifecycleOutcomeProduct::try_new(
                        LifecycleOutcomeProductConstructorParams {
                            form_descriptor: outcome_form,
                            view: outcome_view,
                        },
                    )
                    .map_err(|err| {
                        pre_custody_member_source_error(
                            LifecyclePreCustodyDisposition::PreEffectFailure,
                            err,
                            None,
                        )
                    })?;
                    Ok(LifecycleFamilyOutput { outcome })
                }
            }
        })
    }
}

/// Covers: SI-06, IC-03
/// Contract: build_lifecycle_port_params defaults plan_params to build_lifecycle_stage_plan_params, honors plan_params overrides, and LifecyclePortParams satisfies Copy, Hash, and deterministic BTreeSet total ordering.
/// Arrange: default InstallService params alongside overridden AcquireLock, InspectLock, and FinalizeService LifecyclePortParams.
/// Act: copy default params, insert all four with duplicates into a BTreeSet and a HashSet, and inspect operation kinds and ordering.
/// Assert: default equals build_lifecycle_stage_plan_params(Default::default()), overrides preserve their target operations, HashSet collapses duplicates to 4 distinct entries, and BTreeSet iterates in strictly ascending declared operation order.
#[test]
fn port_params_builder_defaults_overrides_and_total_ordering() {
    // Arrange
    let default_params = build_lifecycle_port_params(LifecyclePortParamsOverrides::default());
    let acquire_lock_params = build_lifecycle_port_params(LifecyclePortParamsOverrides {
        plan_params: Some(build_lifecycle_stage_plan_params(
            LifecycleStagePlanVerifiedParamsOverrides {
                effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
                    operation: LifecyclePrimaryMutationOperation::AcquireLock,
                    authorization: LifecycleStageAuthorizationSpec::Absent,
                    crash_repetition_admitted: true,
                }),
                ..LifecycleStagePlanVerifiedParamsOverrides::default()
            },
        )),
    });
    let inspect_lock_params = build_lifecycle_port_params(LifecyclePortParamsOverrides {
        plan_params: Some(build_lifecycle_stage_plan_params(
            LifecycleStagePlanVerifiedParamsOverrides {
                effect_spec: Some(LifecycleStageEffectSpec::Inspection {
                    operation: LifecycleInspectionOperation::InspectLock,
                }),
                ..LifecycleStagePlanVerifiedParamsOverrides::default()
            },
        )),
    });
    let finalize_params = build_lifecycle_port_params(LifecyclePortParamsOverrides {
        plan_params: Some(build_lifecycle_stage_plan_params(
            LifecycleStagePlanVerifiedParamsOverrides {
                effect_spec: Some(LifecycleStageEffectSpec::SagaCompletion {
                    operation: LifecycleSagaCompletionOperation::FinalizeService,
                    authorization: LifecycleStageAuthorizationSpec::Absent,
                    crash_repetition_admitted: true,
                }),
                ..LifecycleStagePlanVerifiedParamsOverrides::default()
            },
        )),
    });

    // Act
    let copied_default = default_params;
    let ordered: Vec<LifecyclePortParams> = BTreeSet::from([
        finalize_params,
        default_params,
        inspect_lock_params,
        acquire_lock_params,
        copied_default,
    ])
    .into_iter()
    .collect();
    let hashed: HashSet<LifecyclePortParams> = HashSet::from([
        default_params,
        copied_default,
        acquire_lock_params,
        inspect_lock_params,
        finalize_params,
    ]);

    // Assert
    assert_eq!(
        default_params.plan_params,
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides::default())
    );
    assert_eq!(
        acquire_lock_params.plan_params.operation(),
        LifecycleOperationKind::AcquireLock
    );
    assert_eq!(
        inspect_lock_params.plan_params.operation(),
        LifecycleOperationKind::InspectLock
    );
    assert_eq!(
        finalize_params.plan_params.operation(),
        LifecycleOperationKind::FinalizeService
    );
    assert_eq!(hashed.len(), 4);
    assert_eq!(
        ordered,
        vec![
            acquire_lock_params,
            inspect_lock_params,
            default_params,
            finalize_params,
        ]
    );
} // port_params_builder_defaults_overrides_and_total_ordering

/// Covers: SI-06, IC-03
/// Contract: build_lifecycle_payload defaults to a StageExecution key with a Fresh input bundle, honors key and envelope overrides, satisfies Send + Sync + 'static, and derives test-only PartialEq/Eq.
/// Arrange: two default LifecyclePayload instances, a SagaFinalizer ResumeByKey payload, and a SagaCompensation Fresh payload with authorization cleared.
/// Act: compare matching and distinct payloads under PartialEq and destructure fields by move.
/// Assert: LifecyclePayload satisfies Send + Sync + 'static, default payloads compare equal and carry StageExecution plus Fresh with Some(authorization), ResumeByKey and cleared-authorization payloads compare unequal to default and to each other, and destructured keys and envelopes match their overridden values.
#[test]
fn payload_builder_defaults_overrides_and_test_equality() {
    // Arrange
    let default_a = build_lifecycle_payload(LifecyclePayloadOverrides::default());
    let default_b = build_lifecycle_payload(LifecyclePayloadOverrides::default());
    let resume_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            correlation_id: Some([0x7A_u8; CORRELATION_ID_BYTE_LENGTH]),
            ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
        },
    );
    let resume_payload = build_lifecycle_payload(LifecyclePayloadOverrides {
        idempotency_key: Some(resume_key),
        envelope: Some(LifecycleInvocationEnvelope::ResumeByKey),
    });
    let comp_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
            correlation_id: Some([0x8B_u8; CORRELATION_ID_BYTE_LENGTH]),
            ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
        },
    );
    let no_auth_payload = build_lifecycle_payload(LifecyclePayloadOverrides {
        idempotency_key: Some(comp_key),
        envelope: Some(LifecycleInvocationEnvelope::Fresh(
            build_lifecycle_family_input(LifecycleFamilyInputOverrides {
                authorization: Some(None),
                ..LifecycleFamilyInputOverrides::default()
            }),
        )),
    });

    // Act
    let defaults_equal = default_a == default_b;
    let default_differs_from_resume = default_a != resume_payload;
    let default_differs_from_no_auth = default_a != no_auth_payload;
    let resume_differs_from_no_auth = resume_payload != no_auth_payload;
    let LifecyclePayload {
        idempotency_key: default_key,
        envelope: default_envelope,
    } = default_a;
    let LifecyclePayload {
        idempotency_key: extracted_resume_key,
        envelope: extracted_resume_envelope,
    } = resume_payload;
    let LifecyclePayload {
        idempotency_key: extracted_comp_key,
        envelope: extracted_comp_envelope,
    } = no_auth_payload;

    // Assert
    assert_send_sync_static::<LifecyclePayload>();
    assert!(defaults_equal);
    assert!(default_differs_from_resume);
    assert!(default_differs_from_no_auth);
    assert!(resume_differs_from_no_auth);
    assert_eq!(
        default_key.execution_scope_kind(),
        ExecutionIdempotencyScopeKind::StageExecution
    );
    assert!(matches!(
        default_envelope,
        LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
            authorization: Some(_),
            ..
        })
    ));
    assert_eq!(extracted_resume_key, resume_key);
    assert_eq!(
        extracted_resume_envelope,
        LifecycleInvocationEnvelope::ResumeByKey
    );
    assert_eq!(extracted_comp_key, comp_key);
    assert!(matches!(
        extracted_comp_envelope,
        LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
            authorization: None,
            ..
        })
    ));
} // payload_builder_defaults_overrides_and_test_equality

/// Covers: SI-06, IC-03
/// Contract: LifecyclePayload's derived Debug emits descriptor metadata only and redacts every raw byte of any carried SingleUseLifecycleAuthorizationProduct confirmation nonce.
/// Arrange: a LifecyclePayload carrying a SingleUseLifecycleAuthorizationProduct whose 32-byte confirmation_nonce holds a distinctive ASCII marker "TOP_SECRET_CONFIRM_NONCE_9876543".
/// Act: format the LifecyclePayload using std::fmt::Debug.
/// Assert: the Debug string names LifecyclePayload, PresenceConfirmedMutation, UserPersistent, and EvmBytes20 while omitting both the ASCII nonce text and its decimal byte sequence.
#[test]
fn payload_debug_redacts_single_use_confirmation_nonce_bytes() {
    // Arrange
    let marker_nonce = *b"TOP_SECRET_CONFIRM_NONCE_9876543";
    let authorization = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides {
            view: Some(build_lifecycle_authorization_view(
                LifecycleAuthorizationViewOverrides {
                    confirmation_nonce: Some(marker_nonce),
                    ..LifecycleAuthorizationViewOverrides::default()
                },
            )),
            ..SingleUseLifecycleAuthorizationConstructorParamsOverrides::default()
        },
    );
    let payload = build_lifecycle_payload(LifecyclePayloadOverrides {
        envelope: Some(LifecycleInvocationEnvelope::Fresh(
            build_lifecycle_family_input(LifecycleFamilyInputOverrides {
                authorization: Some(Some(authorization)),
                ..LifecycleFamilyInputOverrides::default()
            }),
        )),
        ..LifecyclePayloadOverrides::default()
    });

    // Act
    let debug_output = format!("{payload:?}");

    // Assert
    assert!(debug_output.contains("LifecyclePayload"));
    assert!(debug_output.contains("PresenceConfirmedMutation"));
    assert!(debug_output.contains("UserPersistent"));
    assert!(debug_output.contains("EvmBytes20"));
    assert!(!debug_output.contains("TOP_SECRET_CONFIRM_NONCE"));
    assert!(!debug_output.contains("84, 79, 80, 95"));
} // payload_debug_redacts_single_use_confirmation_nonce_bytes
