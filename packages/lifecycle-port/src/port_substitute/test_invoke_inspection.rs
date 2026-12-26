//! Unit tests covering read-only `InspectLock` and `InspectService` projections across lock scopes, peer handles, TTL expiry, codecs (`FieldFrame`, `EvmAbi`), and wedged daemon units for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, build_execution_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleRootForm, MerkleRootProductConstructorParamsOverrides,
    build_merkle_root_product,
};

use crate::declaration::{
    LifecycleCommandProduct, LifecycleCommandProductConstructorParams,
    LifecycleCommandProductConstructorParamsOverrides, LifecycleCommandView, LifecycleFamilyInput,
    LifecycleFamilyOutput, LifecycleHostPlatform, LifecycleInspectionOperation,
    LifecycleInvocationEnvelope, LifecycleLockCommandViewOverrides, LifecycleLockScope,
    LifecycleLockStatus, LifecycleOperationKind, LifecycleOutcomeProductReceiptParams,
    LifecycleOutcomeView, LifecyclePrivilegeScope, LifecycleServiceCommandViewOverrides,
    LifecycleServiceOutcomeView, LifecycleServiceRegistrationState, LifecycleServiceRuntimeState,
    LifecycleStageEffectSpec, LifecycleStagePlanParams, LifecycleStagePlanVerifiedParamsOverrides,
    LifecycleUnitNameConstructorParamsOverrides, build_lifecycle_command_product,
    build_lifecycle_lock_command_view, build_lifecycle_service_command_view,
    build_lifecycle_stage_plan_params, build_lifecycle_unit_name,
};
use crate::port::{ILifecyclePort, LifecyclePayload, LifecyclePortParams};

use super::test::poll_ready;
use crate::port_substitute::{
    AdvanceLifecycleSubstituteClockParams, AdvanceLifecycleSubstituteClockPayload,
    ApplyLifecycleContractFaultParams, ApplyLifecycleContractFaultPayload,
    DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS, ILifecyclePortContractFaultInjector,
    LifecycleHostUnitKey, LifecyclePortContractFaultMode,
    LifecyclePortSubstituteConstructorParamsOverrides, LifecycleSimulatedLockEntryOverrides,
    SeedLifecycleLockStateParams, SeedLifecycleLockStatePayload, SeedLifecycleServiceStateParams,
    SeedLifecycleServiceStatePayload, SpawnLifecyclePeerInstanceParams,
    SpawnLifecyclePeerInstancePayload, build_lifecycle_port_substitute,
    build_lifecycle_simulated_lock_entry, build_lifecycle_simulated_service_entry,
};

/// Covers: SI-06@v2, IC-03@v2, BRANCH-INVOKE-READ-ONLY-INSPECTION@v2
/// Contract: InspectLock and InspectService read host tables without store calls or mutations, reporting live/competing/expired locks, uninstalled/installed/wedged services, and re-encoded MerkleRootProducts under any requested MerkleCodecKind.
/// Arrange: primary and peer substitute handles, seeded lock entry with 1_000 ms TTL, and seeded service entry inspected under both FieldFrame and EvmAbi codecs plus WedgedFailedRuntimeForEscalation.
/// Act: invoke InspectLock from primary, peer, distinct principal, and after TTL expiry, and invoke InspectService before seed, after seed under FieldFrame and EvmAbi, and while wedged.
/// Assert: InspectLock reports HeldByCaller -> HeldByOtherInstance -> Unlocked (other principal) -> Unlocked (expired); InspectService reports NotInstalled -> InstalledEnabled/Running across both FieldFrame and EvmAbi -> Failed while wedged.
#[test]
fn invoke_read_only_inspections_project_lock_and_service_states() -> Result<(), Box<dyn Error>> {
    // Arrange
    let primary = build_lifecycle_port_substitute(
        LifecyclePortSubstituteConstructorParamsOverrides::default(),
    );
    let peer = primary.spawn_peer_instance(
        SpawnLifecyclePeerInstanceParams,
        SpawnLifecyclePeerInstancePayload,
    )?;
    let lock_unit = build_lifecycle_unit_name(LifecycleUnitNameConstructorParamsOverrides {
        name: Some("inspect.lock".to_owned()),
    });
    let svc_unit = build_lifecycle_unit_name(LifecycleUnitNameConstructorParamsOverrides {
        name: Some("inspect.svc".to_owned()),
    });
    let lock_key = LifecycleHostUnitKey {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        service_unit_id: lock_unit.clone(),
    };
    let svc_key = LifecycleHostUnitKey {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        service_unit_id: svc_unit.clone(),
    };
    let inspect_lock_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::Inspection {
                operation: LifecycleInspectionOperation::InspectLock,
            }),
            ..Default::default()
        });
    let make_lock_inspect = || -> Result<LifecyclePayload, Box<dyn Error>> {
        Ok(LifecyclePayload {
            idempotency_key: build_execution_stage_idempotency_key(Default::default()),
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: LifecycleCommandProduct::try_new(
                    LifecycleCommandProductConstructorParams {
                        form_descriptor: inspect_lock_plan.expected_command_form(),
                        view: LifecycleCommandView::SingleInstanceLock(
                            build_lifecycle_lock_command_view(LifecycleLockCommandViewOverrides {
                                operation: Some(LifecycleOperationKind::InspectLock),
                                service_unit_id: Some(lock_unit.clone()),
                                fencing_token: Some(FencingToken::initial()),
                                ..Default::default()
                            }),
                        ),
                    },
                )?,
                authorization: None,
            }),
        })
    };

    let _ = primary.seed_host_lock_state(
        SeedLifecycleLockStateParams { unit_key: lock_key },
        SeedLifecycleLockStatePayload {
            entry: Some(build_lifecycle_simulated_lock_entry(
                LifecycleSimulatedLockEntryOverrides {
                    holder_instance_id: Some(primary.instance_id()),
                    acquired_at_unix_millis: Some(DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS),
                    lease_expires_at_unix_millis: Some(
                        DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS.saturating_add(1_000),
                    ),
                    ..Default::default()
                },
            )),
        },
    )?;

    // Act — lock inspections
    let out_caller = poll_ready(primary.invoke(
        LifecyclePortParams {
            plan_params: inspect_lock_plan,
        },
        make_lock_inspect()?,
    ))??;
    let out_peer = poll_ready(peer.invoke(
        LifecyclePortParams {
            plan_params: inspect_lock_plan,
        },
        make_lock_inspect()?,
    ))??;
    let other_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x99_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })?;
    let other_principal_inspect = LifecyclePayload {
        idempotency_key: build_execution_stage_idempotency_key(Default::default()),
        envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
            command: build_lifecycle_command_product(
                LifecycleCommandProductConstructorParamsOverrides {
                    view: Some(LifecycleCommandView::SingleInstanceLock(
                        build_lifecycle_lock_command_view(LifecycleLockCommandViewOverrides {
                            operation: Some(LifecycleOperationKind::InspectLock),
                            owner_principal: Some(other_principal),
                            service_unit_id: Some(lock_unit.clone()),
                            ..Default::default()
                        }),
                    )),
                    ..Default::default()
                },
            ),
            authorization: None,
        }),
    };
    let out_other_principal = poll_ready(peer.invoke(
        LifecyclePortParams {
            plan_params: inspect_lock_plan,
        },
        other_principal_inspect,
    ))??;
    let _ = primary.advance_virtual_clock(
        AdvanceLifecycleSubstituteClockParams {
            delta_millis: 1_000,
        },
        AdvanceLifecycleSubstituteClockPayload,
    )?;
    let out_expired = poll_ready(primary.invoke(
        LifecyclePortParams {
            plan_params: inspect_lock_plan,
        },
        make_lock_inspect()?,
    ))??;

    // Act — service inspections across FieldFrame and EvmAbi codecs
    let make_svc_plan = |codec_kind: MerkleCodecKind| {
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::Inspection {
                operation: LifecycleInspectionOperation::InspectService,
            }),
            binary_root_codec: Some(codec_kind),
            ..Default::default()
        })
    };
    let make_svc_inspect = |codec_kind: MerkleCodecKind| {
        let svc_cmd = build_lifecycle_service_command_view(LifecycleServiceCommandViewOverrides {
            operation: Some(LifecycleOperationKind::InspectService),
            service_unit_id: Some(svc_unit.clone()),
            binary_commitment: Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::PlaintextPublic { codec_kind }),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
        LifecyclePayload {
            idempotency_key: build_execution_stage_idempotency_key(Default::default()),
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: build_lifecycle_command_product(
                    LifecycleCommandProductConstructorParamsOverrides {
                        view: Some(LifecycleCommandView::DaemonService(svc_cmd)),
                        ..Default::default()
                    },
                ),
                authorization: None,
            }),
        }
    };
    let plan_field = make_svc_plan(MerkleCodecKind::FieldFrame);
    let plan_evm = make_svc_plan(MerkleCodecKind::EvmAbi);

    let out_uninstalled = poll_ready(primary.invoke(
        LifecyclePortParams {
            plan_params: plan_field,
        },
        make_svc_inspect(MerkleCodecKind::FieldFrame),
    ))??;
    let _ = primary.seed_host_service_state(
        SeedLifecycleServiceStateParams {
            unit_key: svc_key.clone(),
        },
        SeedLifecycleServiceStatePayload {
            entry: Some(build_lifecycle_simulated_service_entry(Default::default())),
        },
    )?;
    let out_installed_field = poll_ready(primary.invoke(
        LifecyclePortParams {
            plan_params: plan_field,
        },
        make_svc_inspect(MerkleCodecKind::FieldFrame),
    ))??;
    let out_installed_evm = poll_ready(primary.invoke(
        LifecyclePortParams {
            plan_params: plan_evm,
        },
        make_svc_inspect(MerkleCodecKind::EvmAbi),
    ))??;
    let _ = primary.apply_subject_fault(
        ApplyLifecycleContractFaultParams {
            fault_mode: LifecyclePortContractFaultMode::WedgedFailedRuntimeForEscalation,
        },
        ApplyLifecycleContractFaultPayload {
            target_unit: Some(svc_key),
        },
    )?;
    let out_wedged = poll_ready(primary.invoke(
        LifecyclePortParams {
            plan_params: plan_evm,
        },
        make_svc_inspect(MerkleCodecKind::EvmAbi),
    ))??;

    // Assert
    let decode_lock = |out: LifecycleFamilyOutput| -> Result<LifecycleLockStatus, Box<dyn Error>> {
        match out
            .outcome
            .decode_receipt(LifecycleOutcomeProductReceiptParams {
                accepted_form: inspect_lock_plan.computed_outcome_form(),
            })? {
            LifecycleOutcomeView::LockOutcome(view) => Ok(view.lock_status),
            LifecycleOutcomeView::ServiceOutcome(_) => Err("expected lock outcome".into()),
        }
    };
    assert_eq!(decode_lock(out_caller)?, LifecycleLockStatus::HeldByCaller);
    assert_eq!(
        decode_lock(out_peer)?,
        LifecycleLockStatus::HeldByOtherInstance
    );
    assert_eq!(
        decode_lock(out_other_principal)?,
        LifecycleLockStatus::Unlocked
    );
    assert_eq!(decode_lock(out_expired)?, LifecycleLockStatus::Unlocked);

    let decode_svc = |plan: LifecycleStagePlanParams,
                      out: LifecycleFamilyOutput|
     -> Result<LifecycleServiceOutcomeView, Box<dyn Error>> {
        match out
            .outcome
            .decode_receipt(LifecycleOutcomeProductReceiptParams {
                accepted_form: plan.computed_outcome_form(),
            })? {
            LifecycleOutcomeView::ServiceOutcome(view) => Ok(view),
            LifecycleOutcomeView::LockOutcome(_) => Err("expected service outcome".into()),
        }
    };
    let u = decode_svc(plan_field, out_uninstalled)?;
    assert_eq!(
        u.registration_state,
        LifecycleServiceRegistrationState::NotInstalled
    );
    assert_eq!(u.runtime_state, LifecycleServiceRuntimeState::Stopped);
    assert!(u.active_binary_commitment.is_none());

    for (plan, out, expected_codec) in [
        (plan_field, out_installed_field, MerkleCodecKind::FieldFrame),
        (plan_evm, out_installed_evm, MerkleCodecKind::EvmAbi),
    ] {
        let view = decode_svc(plan, out)?;
        assert_eq!(
            view.registration_state,
            LifecycleServiceRegistrationState::InstalledEnabled
        );
        assert_eq!(view.runtime_state, LifecycleServiceRuntimeState::Running);
        assert_eq!(view.binary_root_codec, expected_codec);
        let commitment = view
            .active_binary_commitment
            .ok_or("installed service carries active binary commitment")?;
        assert_eq!(commitment.form().codec_kind(), expected_codec);
    }

    let w = decode_svc(plan_evm, out_wedged)?;
    assert_eq!(w.runtime_state, LifecycleServiceRuntimeState::Failed);
    Ok(())
} // invoke_read_only_inspections_project_lock_and_service_states
