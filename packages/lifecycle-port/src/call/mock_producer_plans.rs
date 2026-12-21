//! Shared `test-support` admitted stage-plan construction and authorization-matching helpers for producer and consumer contract runners in [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, MIN_ISSUED_AT_UNIX_MILLIS};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdFormDescriptor, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView,
    PrincipalId, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView, build_compatibility_suite_id, build_principal_id,
};
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleRootForm, MerkleRootProductConstructorParamsOverrides,
    build_merkle_root_product,
};

use crate::declaration::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationFormDescriptor,
    LifecycleAuthorizationKind, LifecycleAuthorizationReceiptParams,
    LifecycleAuthorizationSlotForm, LifecycleAuthorizationView, LifecycleCommandFormDescriptor,
    LifecycleCommandProduct, LifecycleCommandProductConstructorParams,
    LifecycleCommandProductReceiptParams, LifecycleCommandView, LifecycleCrashRepetitionBehavior,
    LifecycleFinalityMode, LifecycleLockCommandView, LifecycleLockScope,
    LifecycleMemberDeclaration, LifecycleOperationKind, LifecycleOperationNarrowing,
    LifecyclePrivilegeScope, LifecycleRestartPolicy, LifecycleServiceCommandView,
    LifecycleSlotRelation, LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
    LifecycleStagePlanParams, LifecycleStagePlanVerifiedParams, LifecycleUnitName,
    MIN_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_LEASE_TTL_MILLIS, RelatedLifecycleInputPair,
    SingleUseLifecycleAuthorizationConstructorParams, SingleUseLifecycleAuthorizationProduct,
};

use super::interface_contract::{LifecycleContractCheck, LifecycleContractError};

pub(super) struct PlanScopeTuple {
    pub(super) privilege_scope: LifecyclePrivilegeScope,
    pub(super) lock_scope: LifecycleLockScope,
    pub(super) principal_id_form: PrincipalIdFormDescriptor,
    pub(super) suite_id_form: CompatibilitySuiteIdFormDescriptor,
    pub(super) binary_root_codec: MerkleCodecKind,
}

pub(super) struct CycleSampleMeta {
    pub(super) confirmation_nonce: [u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
    pub(super) issued_at_unix_millis: u64,
    pub(super) lower_floor: bool,
}

pub(super) fn admitted_primary_finality_modes(
    declaration: &LifecycleMemberDeclaration,
) -> Vec<LifecycleFinalityMode> {
    let mut modes = Vec::new();
    for &mode in declaration.accepted_finality_modes() {
        let disallowed_resumable = mode == LifecycleFinalityMode::Resumable
            && declaration
                .finality_declaration()
                .refusal_can_follow_own_effect();
        if !disallowed_resumable {
            modes.push(mode);
        }
    }
    modes
}

pub(super) fn admitted_auth_specs_for_operation(
    declaration: &LifecycleMemberDeclaration,
    operation: LifecycleOperationKind,
    privilege_scope: LifecyclePrivilegeScope,
    lock_scope: LifecycleLockScope,
    principal_id_form: PrincipalIdFormDescriptor,
) -> Vec<LifecycleStageAuthorizationSpec> {
    if matches!(
        operation.into_narrowing(),
        LifecycleOperationNarrowing::Inspection(_)
    ) {
        return vec![LifecycleStageAuthorizationSpec::Absent];
    }
    let mut specs = Vec::new();
    if declaration
        .accepted_authorization_slots()
        .contains(&LifecycleAuthorizationSlotForm::Absent)
    {
        specs.push(LifecycleStageAuthorizationSpec::Absent);
    }
    for kind in LifecycleAuthorizationKind::ALL {
        if kind == LifecycleAuthorizationKind::LockLeaseRelease
            && operation != LifecycleOperationKind::ReleaseLock
        {
            continue;
        }
        let candidate =
            LifecycleAuthorizationSlotForm::Required(LifecycleAuthorizationFormDescriptor {
                authorization_kind: kind,
                privilege_scope,
                lock_scope,
                principal_id_form,
            });
        if declaration
            .accepted_authorization_slots()
            .contains(&candidate)
        {
            specs.push(LifecycleStageAuthorizationSpec::Required {
                authorization_kind: kind,
                slot_relation: Some(LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor),
            });
        }
    }
    specs
}

pub(super) fn build_plan_for_operation(
    declaration: &LifecycleMemberDeclaration,
    operation: LifecycleOperationKind,
    scope: &PlanScopeTuple,
    primary_finality: LifecycleFinalityMode,
    authorization: LifecycleStageAuthorizationSpec,
) -> LifecycleStagePlanParams {
    let crash_repetition_admitted = declaration.crash_repetition_for_operation(operation)
        == LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash;
    let effect_spec = match operation.into_narrowing() {
        LifecycleOperationNarrowing::Inspection(insp) => {
            LifecycleStageEffectSpec::Inspection { operation: insp }
        }
        LifecycleOperationNarrowing::PrimaryMutation(primary) => match primary_finality {
            LifecycleFinalityMode::Compensable => LifecycleStageEffectSpec::CompensableMutation {
                operation: primary,
                authorization,
                crash_repetition_admitted,
            },
            LifecycleFinalityMode::Resumable => LifecycleStageEffectSpec::ResumableMutation {
                operation: primary,
                authorization,
                crash_repetition_admitted,
            },
        },
        LifecycleOperationNarrowing::SagaCompletion(saga) => {
            LifecycleStageEffectSpec::SagaCompletion {
                operation: saga,
                authorization,
                crash_repetition_admitted,
            }
        }
    };
    LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
        effect_spec,
        host_platform: declaration.host_platform(),
        privilege_scope: scope.privilege_scope,
        lock_scope: scope.lock_scope,
        principal_id_form: scope.principal_id_form,
        suite_id_form: scope.suite_id_form,
        binary_root_codec: scope.binary_root_codec,
    })
}

pub(super) fn build_matching_authorization(
    command_view: &LifecycleCommandView,
    authorization_kind: LifecycleAuthorizationKind,
    confirmation_nonce: [u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
    minimum_fencing_token: FencingToken,
    issued_at_unix_millis: u64,
) -> Result<SingleUseLifecycleAuthorizationProduct, Box<LifecycleContractError>> {
    let cmd_form = command_view.form_descriptor();
    let auth_form = LifecycleAuthorizationFormDescriptor {
        authorization_kind,
        privilege_scope: cmd_form.privilege_scope(),
        lock_scope: cmd_form.lock_scope(),
        principal_id_form: cmd_form.principal_id_form(),
    };
    SingleUseLifecycleAuthorizationProduct::try_new(
        SingleUseLifecycleAuthorizationConstructorParams {
            form_descriptor: auth_form,
            view: LifecycleAuthorizationView {
                authorization_kind,
                privilege_scope: cmd_form.privilege_scope(),
                lock_scope: cmd_form.lock_scope(),
                owner_principal: command_view.owner_principal().clone(),
                service_unit_id: command_view.service_unit_id().clone(),
                confirmation_nonce,
                minimum_fencing_token,
                issued_at_unix_millis,
            },
        },
    )
    .map_err(|err| {
        Box::new(LifecycleContractError::InvalidRegressionCase {
            check: LifecycleContractCheck::ProducerAcceptedCallSucceeds,
            declaration_error: Some(err),
        })
    })
}

pub(super) fn extract_meta_from_related_pair(pair: &RelatedLifecycleInputPair) -> CycleSampleMeta {
    let cmd_form = pair.command.form_descriptor();
    let auth_form = pair.authorization.form_descriptor();
    let default_meta = CycleSampleMeta {
        confirmation_nonce: [0x33_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
        issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
        lower_floor: false,
    };
    let Ok(cmd_view) = pair
        .command
        .decode_receipt(LifecycleCommandProductReceiptParams {
            accepted_form: cmd_form,
        })
    else {
        return default_meta;
    };
    let Ok(auth_view) = pair
        .authorization
        .decode_receipt(LifecycleAuthorizationReceiptParams {
            accepted_form: auth_form,
            expected_command: None,
        })
    else {
        return default_meta;
    };
    CycleSampleMeta {
        confirmation_nonce: auth_view.confirmation_nonce,
        issued_at_unix_millis: auth_view.issued_at_unix_millis,
        lower_floor: auth_view.minimum_fencing_token.sequence()
            < cmd_view.fencing_token().sequence(),
    }
}

pub(super) fn build_lock_sequence_plans(
    declaration: &LifecycleMemberDeclaration,
    scope: &PlanScopeTuple,
    finality_mode: LifecycleFinalityMode,
    acquire_auth: Option<LifecycleStageAuthorizationSpec>,
    release_auth: Option<LifecycleStageAuthorizationSpec>,
) -> Vec<LifecycleStagePlanParams> {
    let mut plans = Vec::new();
    if declaration
        .accepted_operations()
        .contains(&LifecycleOperationKind::InspectLock)
    {
        plans.push(build_plan_for_operation(
            declaration,
            LifecycleOperationKind::InspectLock,
            scope,
            finality_mode,
            LifecycleStageAuthorizationSpec::Absent,
        ));
    }
    if declaration
        .accepted_operations()
        .contains(&LifecycleOperationKind::AcquireLock)
        && let Some(auth) = acquire_auth
    {
        plans.push(build_plan_for_operation(
            declaration,
            LifecycleOperationKind::AcquireLock,
            scope,
            finality_mode,
            auth,
        ));
    }
    if declaration
        .accepted_operations()
        .contains(&LifecycleOperationKind::ReleaseLock)
        && let Some(auth) = release_auth
    {
        plans.push(build_plan_for_operation(
            declaration,
            LifecycleOperationKind::ReleaseLock,
            scope,
            finality_mode,
            auth,
        ));
    }
    plans
}

pub(super) fn build_service_sequence_plans(
    declaration: &LifecycleMemberDeclaration,
    scope: &PlanScopeTuple,
    finality_mode: LifecycleFinalityMode,
    auth: LifecycleStageAuthorizationSpec,
    compensate_only: bool,
) -> Vec<LifecycleStagePlanParams> {
    let mut plans = Vec::new();
    let ops = declaration.accepted_operations();
    if ops.contains(&LifecycleOperationKind::InspectService) {
        plans.push(build_plan_for_operation(
            declaration,
            LifecycleOperationKind::InspectService,
            scope,
            finality_mode,
            LifecycleStageAuthorizationSpec::Absent,
        ));
    }
    if ops.contains(&LifecycleOperationKind::InstallService) {
        plans.push(build_plan_for_operation(
            declaration,
            LifecycleOperationKind::InstallService,
            scope,
            finality_mode,
            auth,
        ));
    }
    if compensate_only {
        if ops.contains(&LifecycleOperationKind::CompensateService) {
            plans.push(build_plan_for_operation(
                declaration,
                LifecycleOperationKind::CompensateService,
                scope,
                finality_mode,
                auth,
            ));
        }
        return plans;
    }
    if finality_mode == LifecycleFinalityMode::Compensable
        && ops.contains(&LifecycleOperationKind::FinalizeService)
    {
        plans.push(build_plan_for_operation(
            declaration,
            LifecycleOperationKind::FinalizeService,
            scope,
            finality_mode,
            auth,
        ));
    }
    for op in [
        LifecycleOperationKind::EnableService,
        LifecycleOperationKind::StartService,
        LifecycleOperationKind::RestartService,
        LifecycleOperationKind::StopService,
        LifecycleOperationKind::RemoveService,
    ] {
        if ops.contains(&op) {
            plans.push(build_plan_for_operation(
                declaration,
                op,
                scope,
                finality_mode,
                auth,
            ));
        }
    }
    plans
}

pub(super) fn principal_for_form(form: PrincipalIdFormDescriptor, byte: u8) -> PrincipalId {
    let fill = if byte == 0_u8 { 1_u8 } else { byte };
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(match form {
            PrincipalIdFormDescriptor::EvmBytes20 => {
                PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
                })
            }
            PrincipalIdFormDescriptor::ProtocolBytes64 => {
                PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                    bytes: [fill; BYTES64_IDENTIFIER_BYTES],
                })
            }
        }),
    })
}

pub(super) fn build_base_command_view_for_form(
    form: LifecycleCommandFormDescriptor,
    operation: LifecycleOperationKind,
    unit: LifecycleUnitName,
    fencing_token: FencingToken,
    principal_byte: u8,
) -> LifecycleCommandView {
    let owner_principal = principal_for_form(form.principal_id_form(), principal_byte);
    match form {
        LifecycleCommandFormDescriptor::SingleInstanceLock {
            host_platform,
            privilege_scope,
            lock_scope,
            ..
        } => LifecycleCommandView::SingleInstanceLock(LifecycleLockCommandView {
            operation,
            host_platform,
            privilege_scope,
            lock_scope,
            owner_principal,
            service_unit_id: unit,
            fencing_token,
            lease_ttl_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS,
        }),
        LifecycleCommandFormDescriptor::DaemonService {
            host_platform,
            privilege_scope,
            lock_scope,
            suite_id_form,
            binary_root_codec,
            ..
        } => {
            let suite =
                build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
                    form_descriptor: Some(suite_id_form),
                    ..Default::default()
                });
            let binary_commitment =
                build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::PlaintextPublic {
                        codec_kind: binary_root_codec,
                    }),
                    ..Default::default()
                });
            LifecycleCommandView::DaemonService(LifecycleServiceCommandView {
                operation,
                host_platform,
                privilege_scope,
                lock_scope,
                owner_principal,
                service_unit_id: unit,
                compatibility_suite_id: suite,
                binary_commitment,
                restart_policy: LifecycleRestartPolicy::OnFailure,
                enable_on_boot: true,
                fencing_token,
                operation_deadline_millis: MIN_LIFECYCLE_DEADLINE_MILLIS,
            })
        }
    }
}

pub(super) fn encode_command_view(
    view: LifecycleCommandView,
    check: LifecycleContractCheck,
) -> Result<LifecycleCommandProduct, Box<LifecycleContractError>> {
    let form = view.form_descriptor();
    LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(|err| {
        Box::new(LifecycleContractError::InvalidRegressionCase {
            check,
            declaration_error: Some(err),
        })
    })
}
