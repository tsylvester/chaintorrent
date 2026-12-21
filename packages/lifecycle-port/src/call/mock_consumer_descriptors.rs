//! Unaccepted closed-descriptor and unaccepted single-use wrapper refusal verification for [`super::run_lifecycle_consumer_contract`].

use boundary_wrappers::idempotency_primitives::{FencingToken, MIN_ISSUED_AT_UNIX_MILLIS};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::declaration::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationSlotForm, LifecycleAuthorizationView,
    LifecycleCommandFormDescriptor, LifecycleCrashRepetitionBehavior, LifecycleFinalityMode,
    LifecycleHostPlatform, LifecycleLockScope, LifecycleMemberDeclaration, LifecycleOperationKind,
    LifecycleOperationNarrowing, LifecyclePrivilegeScope, LifecycleStageAuthorizationSpec,
    LifecycleStageEffectSpec, LifecycleStagePlanParams, LifecycleStagePlanVerifiedParams,
    LifecycleTargetKind, SingleUseLifecycleAuthorizationConstructorParams,
    SingleUseLifecycleAuthorizationProduct,
    build_memory_only_single_use_lifecycle_authorization_product,
    try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form,
};
use crate::error::LifecycleReceiptSlot;

use super::interface::{LifecycleCallDeps, LifecycleRegisteredMember};
use super::interface_contract::{LifecycleContractCheck, LifecycleContractError};
use super::mock_contract_core::{
    execution_scope_for_operation, increment_count, next_idempotency_key, next_unit_name,
    snapshot_fresh_case,
};
use super::mock_contract_verify::{RefusalExpectation, verify_refusal_on_call_and_direct_port};
use super::mock_producer_plans::{
    PlanScopeTuple, admitted_auth_specs_for_operation, admitted_primary_finality_modes,
    build_base_command_view_for_form, build_matching_authorization, build_plan_for_operation,
    encode_command_view,
};

pub(super) struct ConsumerRefusalContext<'a> {
    pub(super) deps: &'a LifecycleCallDeps,
    pub(super) registered: &'a LifecycleRegisteredMember,
    pub(super) seed: [u8; 32],
    pub(super) cases_per_form: u32,
    pub(super) key_counter: &'a mut u64,
    pub(super) unit_counter: &'a mut u64,
    pub(super) stream_tag: &'a mut u64,
    pub(super) refusal_cases_verified: &'a mut usize,
}

pub(super) fn first_accepted_scope(declaration: &LifecycleMemberDeclaration) -> PlanScopeTuple {
    PlanScopeTuple {
        privilege_scope: declaration
            .accepted_privilege_scopes()
            .iter()
            .next()
            .copied()
            .unwrap_or(LifecyclePrivilegeScope::UserPersistent),
        lock_scope: declaration
            .accepted_lock_scopes()
            .iter()
            .next()
            .copied()
            .unwrap_or(LifecycleLockScope::UserPrincipalSingleInstance),
        principal_id_form: declaration
            .accepted_principal_id_forms()
            .iter()
            .next()
            .copied()
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        suite_id_form: declaration
            .accepted_suite_id_forms()
            .iter()
            .next()
            .copied()
            .unwrap_or(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64),
        binary_root_codec: declaration
            .accepted_binary_root_codecs()
            .iter()
            .next()
            .copied()
            .unwrap_or(MerkleCodecKind::FieldFrame),
    }
}

pub(super) fn first_admitted_op_for_target(
    declaration: &LifecycleMemberDeclaration,
    target: LifecycleTargetKind,
    require_mutation: bool,
) -> Option<LifecycleOperationKind> {
    declaration
        .accepted_operations()
        .iter()
        .copied()
        .find(|op| {
            op.target_kind() == target && (!require_mutation || op.is_irreversible_mutation())
        })
}

fn build_plan_for_unaccepted_check(
    declaration: &LifecycleMemberDeclaration,
    operation: LifecycleOperationKind,
    host_platform: LifecycleHostPlatform,
    scope: &PlanScopeTuple,
    finality_mode: LifecycleFinalityMode,
    authorization: LifecycleStageAuthorizationSpec,
) -> LifecycleStagePlanParams {
    let crash_repetition_admitted = declaration.crash_repetition_for_operation(operation)
        == LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash;
    let effect_spec = match operation.into_narrowing() {
        LifecycleOperationNarrowing::Inspection(insp) => {
            LifecycleStageEffectSpec::Inspection { operation: insp }
        }
        LifecycleOperationNarrowing::PrimaryMutation(primary) => match finality_mode {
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
        host_platform,
        privilege_scope: scope.privilege_scope,
        lock_scope: scope.lock_scope,
        principal_id_form: scope.principal_id_form,
        suite_id_form: scope.suite_id_form,
        binary_root_codec: scope.binary_root_codec,
    })
}

fn collect_unaccepted_descriptor_plans(
    declaration: &LifecycleMemberDeclaration,
    base_scope: &PlanScopeTuple,
    base_op: LifecycleOperationKind,
    base_finality: LifecycleFinalityMode,
    base_auth_spec: LifecycleStageAuthorizationSpec,
    primary_modes: &[LifecycleFinalityMode],
) -> Vec<(LifecycleStagePlanParams, bool)> {
    let host = declaration.host_platform();
    let mut plans = Vec::new();
    let mut push = |op, plat, scope: &PlanScopeTuple, mode, auth, with_auth| {
        plans.push((
            build_plan_for_unaccepted_check(declaration, op, plat, scope, mode, auth),
            with_auth,
        ));
    };
    for plat in LifecycleHostPlatform::ALL {
        if plat != host {
            push(
                base_op,
                plat,
                base_scope,
                base_finality,
                base_auth_spec,
                true,
            );
        }
    }
    for privilege_scope in LifecyclePrivilegeScope::ALL {
        if !declaration
            .accepted_privilege_scopes()
            .contains(&privilege_scope)
        {
            let scope = PlanScopeTuple {
                privilege_scope,
                ..*base_scope
            };
            push(base_op, host, &scope, base_finality, base_auth_spec, true);
        }
    }
    for lock_scope in LifecycleLockScope::ALL {
        if !declaration.accepted_lock_scopes().contains(&lock_scope) {
            let scope = PlanScopeTuple {
                lock_scope,
                ..*base_scope
            };
            push(base_op, host, &scope, base_finality, base_auth_spec, true);
        }
    }
    for principal_id_form in PrincipalIdFormDescriptor::ALL {
        if !declaration
            .accepted_principal_id_forms()
            .contains(&principal_id_form)
        {
            let scope = PlanScopeTuple {
                principal_id_form,
                ..*base_scope
            };
            push(base_op, host, &scope, base_finality, base_auth_spec, true);
        }
    }
    for binary_root_codec in MerkleCodecKind::ALL {
        if !declaration
            .accepted_binary_root_codecs()
            .contains(&binary_root_codec)
        {
            let scope = PlanScopeTuple {
                binary_root_codec,
                ..*base_scope
            };
            push(base_op, host, &scope, base_finality, base_auth_spec, true);
        }
    }
    for op in LifecycleOperationKind::ALL {
        if !declaration.accepted_operations().contains(&op) {
            push(
                op,
                host,
                base_scope,
                base_finality,
                LifecycleStageAuthorizationSpec::Absent,
                false,
            );
        }
    }
    for mode in LifecycleFinalityMode::ALL {
        if !primary_modes.contains(&mode) {
            push(base_op, host, base_scope, mode, base_auth_spec, true);
        }
    }
    plans
}

pub(super) async fn verify_unaccepted_descriptors_and_wrappers(
    ctx: &mut ConsumerRefusalContext<'_>,
) -> Result<(), Box<LifecycleContractError>> {
    let declaration = ctx.registered.declaration.clone();
    let base_scope = first_accepted_scope(&declaration);
    let primary_modes = admitted_primary_finality_modes(&declaration);
    let base_finality = primary_modes
        .first()
        .copied()
        .unwrap_or(LifecycleFinalityMode::Compensable);
    let base_op =
        first_admitted_op_for_target(&declaration, LifecycleTargetKind::DaemonService, true)
            .or_else(|| {
                first_admitted_op_for_target(
                    &declaration,
                    LifecycleTargetKind::SingleInstanceLock,
                    true,
                )
            })
            .unwrap_or(LifecycleOperationKind::InstallService);
    let base_auth_spec = admitted_auth_specs_for_operation(
        &declaration,
        base_op,
        base_scope.privilege_scope,
        base_scope.lock_scope,
        base_scope.principal_id_form,
    )
    .into_iter()
    .find(|spec| matches!(spec, LifecycleStageAuthorizationSpec::Required { .. }))
    .unwrap_or(LifecycleStageAuthorizationSpec::Absent);

    let descriptor_plans = collect_unaccepted_descriptor_plans(
        &declaration,
        &base_scope,
        base_op,
        base_finality,
        base_auth_spec,
        &primary_modes,
    );

    for (plan_params, include_auth) in descriptor_plans {
        let unit = next_unit_name("ct-unacc", *ctx.unit_counter)?;
        *ctx.unit_counter = ctx.unit_counter.wrapping_add(1);
        let cmd_view = build_base_command_view_for_form(
            plan_params.expected_command_form(),
            plan_params.operation(),
            unit,
            FencingToken::initial(),
            0x21_u8,
        );
        let auth = if include_auth {
            match plan_params.authorization_slot() {
                LifecycleAuthorizationSlotForm::Required(auth_form) => {
                    Some(build_matching_authorization(
                        &cmd_view,
                        auth_form.authorization_kind,
                        [0x71_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
                        FencingToken::initial(),
                        MIN_ISSUED_AT_UNIX_MILLIS,
                    )?)
                }
                LifecycleAuthorizationSlotForm::Absent => None,
            }
        } else {
            None
        };
        let cmd = encode_command_view(
            cmd_view,
            LifecycleContractCheck::ConsumerUnacceptedDescriptorRefused,
        )?;
        let scope = execution_scope_for_operation(plan_params.operation(), false);
        let key =
            next_idempotency_key(ctx.seed, ctx.key_counter, scope, MIN_ISSUED_AT_UNIX_MILLIS)?;
        let case = snapshot_fresh_case(
            LifecycleContractCheck::ConsumerUnacceptedDescriptorRefused,
            plan_params,
            key,
            &cmd,
            auth.as_ref(),
        );
        verify_refusal_on_call_and_direct_port(
            ctx.deps,
            ctx.registered,
            RefusalExpectation::ReceiptFormRefusalAnySlot,
            &case,
        )
        .await?;
        increment_count(ctx.refusal_cases_verified)?;
    }

    // Mismatched command form against an accepted stage plan.
    let accepted_plan = build_plan_for_operation(
        &declaration,
        base_op,
        &base_scope,
        base_finality,
        base_auth_spec,
    );
    let opposite_cmd_form = match accepted_plan.expected_command_form() {
        LifecycleCommandFormDescriptor::DaemonService {
            host_platform,
            privilege_scope,
            lock_scope,
            principal_id_form,
            ..
        } => LifecycleCommandFormDescriptor::SingleInstanceLock {
            host_platform,
            privilege_scope,
            lock_scope,
            principal_id_form,
        },
        LifecycleCommandFormDescriptor::SingleInstanceLock {
            host_platform,
            privilege_scope,
            lock_scope,
            principal_id_form,
        } => LifecycleCommandFormDescriptor::DaemonService {
            host_platform,
            privilege_scope,
            lock_scope,
            principal_id_form,
            suite_id_form: base_scope.suite_id_form,
            binary_root_codec: base_scope.binary_root_codec,
        },
    };
    let opposite_op = match opposite_cmd_form.target_kind() {
        LifecycleTargetKind::SingleInstanceLock => LifecycleOperationKind::AcquireLock,
        LifecycleTargetKind::DaemonService => LifecycleOperationKind::InstallService,
    };
    let unit = next_unit_name("ct-cmdmis", *ctx.unit_counter)?;
    *ctx.unit_counter = ctx.unit_counter.wrapping_add(1);
    let opposite_view = build_base_command_view_for_form(
        opposite_cmd_form,
        opposite_op,
        unit,
        FencingToken::initial(),
        0x22_u8,
    );
    let opposite_auth = match accepted_plan.authorization_slot() {
        LifecycleAuthorizationSlotForm::Required(auth_form) => Some(build_matching_authorization(
            &opposite_view,
            auth_form.authorization_kind,
            [0x72_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
            FencingToken::initial(),
            MIN_ISSUED_AT_UNIX_MILLIS,
        )?),
        LifecycleAuthorizationSlotForm::Absent => None,
    };
    let opposite_cmd = encode_command_view(
        opposite_view,
        LifecycleContractCheck::ConsumerUnacceptedDescriptorRefused,
    )?;
    let key = next_idempotency_key(
        ctx.seed,
        ctx.key_counter,
        execution_scope_for_operation(accepted_plan.operation(), false),
        MIN_ISSUED_AT_UNIX_MILLIS,
    )?;
    let cmd_mismatch_case = snapshot_fresh_case(
        LifecycleContractCheck::ConsumerUnacceptedDescriptorRefused,
        accepted_plan,
        key,
        &opposite_cmd,
        opposite_auth.as_ref(),
    );
    verify_refusal_on_call_and_direct_port(
        ctx.deps,
        ctx.registered,
        RefusalExpectation::ReceiptFormRefusalAnySlot,
        &cmd_mismatch_case,
    )
    .await?;
    increment_count(ctx.refusal_cases_verified)?;

    // Unaccepted single-use wrapper forms: MemoryOnly and SignedIntent PublicUnscoped.
    if let LifecycleAuthorizationSlotForm::Required(auth_form) = accepted_plan.authorization_slot()
    {
        let unit = next_unit_name("ct-wrap", *ctx.unit_counter)?;
        *ctx.unit_counter = ctx.unit_counter.wrapping_add(1);
        let cmd_view = build_base_command_view_for_form(
            accepted_plan.expected_command_form(),
            accepted_plan.operation(),
            unit.clone(),
            FencingToken::initial(),
            0x23_u8,
        );
        let auth_view = LifecycleAuthorizationView {
            authorization_kind: auth_form.authorization_kind,
            privilege_scope: auth_form.privilege_scope,
            lock_scope: auth_form.lock_scope,
            owner_principal: cmd_view.owner_principal().clone(),
            service_unit_id: unit,
            confirmation_nonce: [0x73_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
            minimum_fencing_token: FencingToken::initial(),
            issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
        };
        let cmd = encode_command_view(
            cmd_view,
            LifecycleContractCheck::ConsumerUnacceptedDescriptorRefused,
        )?;
        let valid_auth = SingleUseLifecycleAuthorizationProduct::try_new(
            SingleUseLifecycleAuthorizationConstructorParams {
                form_descriptor: auth_form,
                view: auth_view.clone(),
            },
        )
        .map_err(|err| {
            Box::new(LifecycleContractError::InvalidRegressionCase {
                check: LifecycleContractCheck::ConsumerUnacceptedDescriptorRefused,
                declaration_error: Some(err),
            })
        })?;

        let memory_only = build_memory_only_single_use_lifecycle_authorization_product(&auth_view);
        let signed_intent =
            try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form(
                auth_form,
                SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: auth_form.encoded_byte_length(),
                },
                valid_auth.encoded_bytes(),
            )
            .map_err(|err| {
                Box::new(LifecycleContractError::InvalidRegressionCase {
                    check: LifecycleContractCheck::ConsumerUnacceptedDescriptorRefused,
                    declaration_error: Some(err),
                })
            })?;

        for bad_auth in [memory_only, signed_intent] {
            let key = next_idempotency_key(
                ctx.seed,
                ctx.key_counter,
                execution_scope_for_operation(accepted_plan.operation(), false),
                MIN_ISSUED_AT_UNIX_MILLIS,
            )?;
            let wrapper_case = snapshot_fresh_case(
                LifecycleContractCheck::ConsumerUnacceptedDescriptorRefused,
                accepted_plan,
                key,
                &cmd,
                Some(&bad_auth),
            );
            verify_refusal_on_call_and_direct_port(
                ctx.deps,
                ctx.registered,
                RefusalExpectation::ReceiptFormRefusalOnSlot(LifecycleReceiptSlot::Authorization),
                &wrapper_case,
            )
            .await?;
            increment_count(ctx.refusal_cases_verified)?;
        }

        // Absent authorization supplied to Required stage plan.
        let key = next_idempotency_key(
            ctx.seed,
            ctx.key_counter,
            execution_scope_for_operation(accepted_plan.operation(), false),
            MIN_ISSUED_AT_UNIX_MILLIS,
        )?;
        let missing_auth_case = snapshot_fresh_case(
            LifecycleContractCheck::ConsumerUnacceptedDescriptorRefused,
            accepted_plan,
            key,
            &cmd,
            None,
        );
        verify_refusal_on_call_and_direct_port(
            ctx.deps,
            ctx.registered,
            RefusalExpectation::ReceiptFormRefusalOnSlot(LifecycleReceiptSlot::Authorization),
            &missing_auth_case,
        )
        .await?;
        increment_count(ctx.refusal_cases_verified)?;
    }

    Ok(())
}
