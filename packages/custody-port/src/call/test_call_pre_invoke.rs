//! Unit tests covering all pre-invoke refusal gates of [`super::call_custody`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    CustodyCrashRepetitionBehavior, CustodyIdentifier, CustodyInputSlot, CustodyMemberDeclaration,
    CustodyMemberDeclarationInfallibleParamsOverrides, CustodyOperationKind,
    CustodyRoleTopologySpec, CustodyStagePlanParamsOverrides, DeviceRole,
    SharedCompensableOperation, SharedResumableOperation,
    build_custody_member_declaration_infallible_params, build_custody_stage_plan_params,
};
use crate::error::{
    CustodyCause, CustodyDisposition, CustodyErrorConstructorParamsOverrides, CustodyRefusalDetail,
    CustodyRefusedSlot, CustodyUnconsumedInputsOverrides, build_custody_error,
    build_custody_unconsumed_inputs,
};
use crate::port::{
    CustodyFamilyInput, CustodyInvocationEnvelope, ProvisionRootAuthorityRequestOverrides,
    ReadCustodiedMaterialRequestOverrides, build_provision_root_authority_request,
    build_read_custodied_material_request,
};

use super::call_custody;
use super::mock::{
    CustodyCallDepsOverrides, CustodyCallMemberOverrides, CustodyCallParamsOverrides,
    CustodyCallPayloadOverrides, build_custody_call_deps, build_custody_call_member,
    build_custody_call_params, build_custody_call_payload,
};
use super::test_support_port::{ConfigurableTestCustodyPort, TestPortMode, poll_ready};

/// Covers: IW-02@v4, CR-07@v4, BRANCH-CALL-REFUSE-UNSELECTED-IDENTIFIER@v3
/// Contract: call_custody refuses an unregistered CustodyIdentifier with ValueRefusal + UnselectedIdentifier ahead of any port call and returns all unconsumed wrappers intact.
/// Arrange: an empty CustodyCallDeps registry and a Fresh ProvisionRootAuthority payload carrying a HolderSeed SecretWrapper.
/// Act: invoke call_custody and inspect the whole returned CustodyError and moved CustodyUnconsumedInputs.
/// Assert: matches the whole expected CustodyError (ValueRefusal, Keyring, ProvisionRootAuthority, UnselectedIdentifier) and moves the HolderSeed SecretWrapper intact.
#[test]
fn call_custody_refuses_unselected_identifier_and_recovers_unconsumed_wrappers() {
    // Arrange
    let deps = build_custody_call_deps(CustodyCallDepsOverrides::default());
    let params = build_custody_call_params(CustodyCallParamsOverrides::default());
    let payload = build_custody_call_payload(CustodyCallPayloadOverrides {
        envelope: Some(CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides {
                    holder_seed: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                                declared_byte_length: 32,
                            }),
                            secret_bytes: Some(vec![0xA1_u8; 32]),
                        },
                    )),
                    ..Default::default()
                }),
            )),
        ))),
        ..Default::default()
    });
    let expected_unconsumed = build_custody_unconsumed_inputs(CustodyUnconsumedInputsOverrides {
        secrets: Some(vec![build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                    declared_byte_length: 32,
                }),
                secret_bytes: Some(vec![0xA1_u8; 32]),
            },
        )]),
        ..Default::default()
    });
    let expected_err = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::ValueRefusal),
        member_identifier: Some(Some(CustodyIdentifier::Keyring)),
        operation_kind: Some(Some(CustodyOperationKind::ProvisionRootAuthority)),
        cause: Some(CustodyCause::RefusalDetail(
            CustodyRefusalDetail::UnselectedIdentifier {
                identifier: CustodyIdentifier::Keyring,
            },
        )),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides {
                secrets: Some(vec![build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                            declared_byte_length: 32,
                        }),
                        secret_bytes: Some(vec![0xA1_u8; 32]),
                    },
                )]),
                ..Default::default()
            },
        )),
    });

    // Act
    let err = poll_ready(call_custody(&deps, params, payload))
        .expect_err("unregistered member must be refused");

    // Assert
    assert_eq!(&err, &expected_err);
    assert_eq!(err.into_unconsumed_inputs(), expected_unconsumed);
} // call_custody_refuses_unselected_identifier_and_recovers_unconsumed_wrappers

/// Covers: IW-02@v4, CR-07@v4, BRANCH-CALL-REFUSE-INVALID-EXECUTION-IDEMPOTENCY-KEY@v3
/// Contract: call_custody refuses SagaRun or scope-mismatched idempotency keys ahead of receipt projection or port invocation across irreversible and read-only operations.
/// Arrange: a registered Keyring member, an irreversible ProvisionRootAuthority call with SagaRun key, and a ReadCustodiedMaterial call with SagaCompensation key.
/// Act: invoke call_custody on both invalid keys.
/// Assert: both match the whole expected CustodyError (ValueRefusal + InvalidExecutionIdempotencyKey), zero port invocations occur, and ProvisionRootAuthority recovers its HolderSeed wrapper intact.
#[test]
fn call_custody_refuses_invalid_execution_idempotency_key_and_recovers_wrappers() {
    // Arrange
    let port = Arc::new(ConfigurableTestCustodyPort::new(TestPortMode::Conforming));
    let member = build_custody_call_member(port.clone(), CustodyCallMemberOverrides::default());
    let deps = build_custody_call_deps(CustodyCallDepsOverrides {
        members: Some(BTreeMap::from([(CustodyIdentifier::Keyring, member)])),
    });
    let saga_run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let bad_irrev_payload = build_custody_call_payload(CustodyCallPayloadOverrides {
        idempotency_key: Some(saga_run_key),
        envelope: Some(CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides {
                    holder_seed: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                                declared_byte_length: 32,
                            }),
                            secret_bytes: Some(vec![0xB2_u8; 32]),
                        },
                    )),
                    ..Default::default()
                }),
            )),
        ))),
    });
    let expected_unconsumed = build_custody_unconsumed_inputs(CustodyUnconsumedInputsOverrides {
        secrets: Some(vec![build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                    declared_byte_length: 32,
                }),
                secret_bytes: Some(vec![0xB2_u8; 32]),
            },
        )]),
        ..Default::default()
    });
    let expected_irrev_err = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::ValueRefusal),
        member_identifier: Some(Some(CustodyIdentifier::Keyring)),
        operation_kind: Some(Some(CustodyOperationKind::ProvisionRootAuthority)),
        cause: Some(CustodyCause::RefusalDetail(
            CustodyRefusalDetail::InvalidExecutionIdempotencyKey { key: saga_run_key },
        )),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides {
                secrets: Some(vec![build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                            declared_byte_length: 32,
                        }),
                        secret_bytes: Some(vec![0xB2_u8; 32]),
                    },
                )]),
                ..Default::default()
            },
        )),
    });
    let comp_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
        ..Default::default()
    });
    let read_params = build_custody_call_params(CustodyCallParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let read_payload = build_custody_call_payload(CustodyCallPayloadOverrides {
        idempotency_key: Some(comp_key),
        envelope: Some(CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ReadCustodiedMaterial(Box::new(
                build_read_custodied_material_request(
                    ReadCustodiedMaterialRequestOverrides::default(),
                ),
            )),
        ))),
    });
    let expected_read_err = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::ValueRefusal),
        member_identifier: Some(Some(CustodyIdentifier::Keyring)),
        operation_kind: Some(Some(CustodyOperationKind::ReadCustodiedMaterial)),
        cause: Some(CustodyCause::RefusalDetail(
            CustodyRefusalDetail::InvalidExecutionIdempotencyKey { key: comp_key },
        )),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides::default(),
        )),
    });

    // Act
    let err_irrev = poll_ready(call_custody(
        &deps,
        build_custody_call_params(CustodyCallParamsOverrides::default()),
        bad_irrev_payload,
    ))
    .expect_err("SagaRun key must be refused");
    let err_read = poll_ready(call_custody(&deps, read_params, read_payload))
        .expect_err("ReadCustodiedMaterial must refuse SagaCompensation key");

    // Assert
    assert_eq!(&err_irrev, &expected_irrev_err);
    assert_eq!(err_irrev.into_unconsumed_inputs(), expected_unconsumed);
    assert_eq!(&err_read, &expected_read_err);
    assert!(err_read.into_unconsumed_inputs().is_empty());
    assert_eq!(port.invoke_count(), 0);
} // call_custody_refuses_invalid_execution_idempotency_key_and_recovers_wrappers

/// Covers: IW-02@v4, CR-07@v4, BRANCH-CALL-REFUSE-READ-ONLY-RESUME-BY-KEY@v3
/// Contract: call_custody refuses ResumeByKey on ReadCustodiedMaterial with ValueRefusal + MissingInFlightResumeRecord ahead of port invocation.
/// Arrange: a registered Keyring member, Root ReadCustodiedMaterial params, and a StageExecution ResumeByKey payload.
/// Act: invoke call_custody.
/// Assert: matches the whole expected CustodyError (ValueRefusal + MissingInFlightResumeRecord) with empty unconsumed inputs and zero port invocations.
#[test]
fn call_custody_refuses_read_only_resume_by_key_before_port_invoke() {
    // Arrange
    let port = Arc::new(ConfigurableTestCustodyPort::new(TestPortMode::Conforming));
    let member = build_custody_call_member(port.clone(), CustodyCallMemberOverrides::default());
    let deps = build_custody_call_deps(CustodyCallDepsOverrides {
        members: Some(BTreeMap::from([(CustodyIdentifier::Keyring, member)])),
    });
    let params = build_custody_call_params(CustodyCallParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let payload = build_custody_call_payload(CustodyCallPayloadOverrides {
        envelope: Some(CustodyInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let expected_err = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::ValueRefusal),
        member_identifier: Some(Some(CustodyIdentifier::Keyring)),
        operation_kind: Some(Some(CustodyOperationKind::ReadCustodiedMaterial)),
        cause: Some(CustodyCause::RefusalDetail(
            CustodyRefusalDetail::MissingInFlightResumeRecord {
                key: payload.idempotency_key,
            },
        )),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides::default(),
        )),
    });

    // Act
    let err = poll_ready(call_custody(&deps, params, payload))
        .expect_err("read-only ResumeByKey must be refused");

    // Assert
    assert_eq!(&err, &expected_err);
    assert!(err.into_unconsumed_inputs().is_empty());
    assert_eq!(port.invoke_count(), 0);
} // call_custody_refuses_read_only_resume_by_key_before_port_invoke

/// Covers: IW-02@v4, IW-05@v4, BRANCH-CALL-REFUSE-RESUME-PLAN-UNACCEPTED-BY-DECLARATION@v3
/// Contract: call_custody enforces member-declaration plan admission (operation, role, protection, KDF, user presence, crash repetition) on irreversible ResumeByKey envelopes ahead of port invocation.
/// Arrange: a ReaderOnly member declaration requiring MayRepeatRequiresPlanAdmission, and two ResumeByKey plans: one for unsupported Root ProvisionRootAuthority and one with unadmitted crash repetition.
/// Act: invoke call_custody on both ResumeByKey envelopes.
/// Assert: both match the whole expected CustodyError (ValueRefusal + ReceiptFormRefusal on the leading input slot) with empty unconsumed inputs and zero port invocations.
#[test]
fn call_custody_refuses_resume_by_key_when_plan_unaccepted_by_declaration() {
    // Arrange
    let port = Arc::new(ConfigurableTestCustodyPort::new(TestPortMode::Conforming));
    let decl = CustodyMemberDeclaration::new(build_custody_member_declaration_infallible_params(
        CustodyMemberDeclarationInfallibleParamsOverrides {
            role_topology: Some(CustodyRoleTopologySpec::ReaderOnly {
                primary_shared_compensable: SharedCompensableOperation::PersistEntitlementEnvelope,
                additional_shared_compensable: BTreeSet::new(),
                shared_resumable_operations: BTreeSet::from([
                    SharedResumableOperation::PurgeRevokedDeviceCustody,
                ]),
                supports_read_operation: false,
            }),
            crash_repetition_behavior: Some(
                CustodyCrashRepetitionBehavior::MayRepeatRequiresPlanAdmission,
            ),
            ..Default::default()
        },
    ));
    let member = build_custody_call_member(
        port.clone(),
        CustodyCallMemberOverrides {
            declaration: Some(decl),
        },
    );
    let deps = build_custody_call_deps(CustodyCallDepsOverrides {
        members: Some(BTreeMap::from([(CustodyIdentifier::Keyring, member)])),
    });
    let root_resume_params = build_custody_call_params(CustodyCallParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::ProvisionRootAuthority),
                admits_crash_repetition: Some(true),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let unadm_params = build_custody_call_params(CustodyCallParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Reader),
                operation_kind: Some(CustodyOperationKind::PurgeRevokedDeviceCustody),
                admits_crash_repetition: Some(false),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let expected_role_err = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::ValueRefusal),
        member_identifier: Some(Some(CustodyIdentifier::Keyring)),
        operation_kind: Some(Some(CustodyOperationKind::ProvisionRootAuthority)),
        cause: Some(CustodyCause::RefusalDetail(
            CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::HolderSeedMaterial),
                operation_kind: CustodyOperationKind::ProvisionRootAuthority,
            },
        )),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides::default(),
        )),
    });
    let expected_crash_err = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::ValueRefusal),
        member_identifier: Some(Some(CustodyIdentifier::Keyring)),
        operation_kind: Some(Some(CustodyOperationKind::PurgeRevokedDeviceCustody)),
        cause: Some(CustodyCause::RefusalDetail(
            CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::BlobHeader),
                operation_kind: CustodyOperationKind::PurgeRevokedDeviceCustody,
            },
        )),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides::default(),
        )),
    });

    // Act
    let err_role = poll_ready(call_custody(
        &deps,
        root_resume_params,
        build_custody_call_payload(CustodyCallPayloadOverrides {
            envelope: Some(CustodyInvocationEnvelope::ResumeByKey),
            ..Default::default()
        }),
    ))
    .expect_err("unsupported Root op on ReaderOnly declaration must fail");
    let err_crash = poll_ready(call_custody(
        &deps,
        unadm_params,
        build_custody_call_payload(CustodyCallPayloadOverrides {
            envelope: Some(CustodyInvocationEnvelope::ResumeByKey),
            ..Default::default()
        }),
    ))
    .expect_err("unadmitted crash repetition must fail on ResumeByKey");

    // Assert
    assert_eq!(&err_role, &expected_role_err);
    assert!(err_role.into_unconsumed_inputs().is_empty());
    assert_eq!(&err_crash, &expected_crash_err);
    assert!(err_crash.into_unconsumed_inputs().is_empty());
    assert_eq!(port.invoke_count(), 0);
} // call_custody_refuses_resume_by_key_when_plan_unaccepted_by_declaration

/// Covers: IW-02@v4, IW-04@v4, IW-05@v4, CR-07@v4, BRANCH-CALL-REFUSE-FRESH-INPUT-FORM-PROJECTION@v3
/// Contract: call_custody refuses MemoryOnly secret persistence during project_input_form ahead of accept_custody and port invoke, preserving the exact MemoryOnlySecretPersistenceForbidden detail and moving all wrappers back intact.
/// Arrange: a Fresh ProvisionRootAuthority request carrying a MemoryOnly DecryptedCredential wrapper in holder_seed.
/// Act: invoke call_custody.
/// Assert: matches the whole expected CustodyError (ValueRefusal + MemoryOnlySecretPersistenceForbidden), zero port invocations, and the moved MemoryOnly SecretWrapper intact.
#[test]
fn call_custody_refuses_fresh_input_projection_violation_and_recovers_wrappers() {
    // Arrange
    let port = Arc::new(ConfigurableTestCustodyPort::new(TestPortMode::Conforming));
    let member = build_custody_call_member(port.clone(), CustodyCallMemberOverrides::default());
    let deps = build_custody_call_deps(CustodyCallDepsOverrides {
        members: Some(BTreeMap::from([(CustodyIdentifier::Keyring, member)])),
    });
    let bad_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let payload = build_custody_call_payload(CustodyCallPayloadOverrides {
        envelope: Some(CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides {
                    holder_seed: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(bad_form),
                            secret_bytes: Some(vec![0xCC_u8; 32]),
                        },
                    )),
                    ..Default::default()
                }),
            )),
        ))),
        ..Default::default()
    });
    let expected_unconsumed = build_custody_unconsumed_inputs(CustodyUnconsumedInputsOverrides {
        secrets: Some(vec![build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(bad_form),
                secret_bytes: Some(vec![0xCC_u8; 32]),
            },
        )]),
        ..Default::default()
    });
    let expected_err = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::ValueRefusal),
        member_identifier: Some(Some(CustodyIdentifier::Keyring)),
        operation_kind: Some(Some(CustodyOperationKind::ProvisionRootAuthority)),
        cause: Some(CustodyCause::RefusalDetail(
            CustodyRefusalDetail::MemoryOnlySecretPersistenceForbidden {
                input_slot: CustodyInputSlot::HolderSeedMaterial,
                secret_form: bad_form,
            },
        )),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides {
                secrets: Some(vec![build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(bad_form),
                        secret_bytes: Some(vec![0xCC_u8; 32]),
                    },
                )]),
                ..Default::default()
            },
        )),
    });

    // Act
    let err = poll_ready(call_custody(
        &deps,
        build_custody_call_params(CustodyCallParamsOverrides::default()),
        payload,
    ))
    .expect_err("MemoryOnly secret must fail input form projection");

    // Assert
    assert_eq!(&err, &expected_err);
    assert_eq!(err.into_unconsumed_inputs(), expected_unconsumed);
    assert_eq!(port.invoke_count(), 0);
} // call_custody_refuses_fresh_input_projection_violation_and_recovers_wrappers

/// Covers: IW-02@v4, IW-04@v4, IW-05@v4, CR-07@v4, BRANCH-CALL-REFUSE-FRESH-ACCEPTANCE@v3
/// Contract: call_custody runs accept_custody after project_input_form and maps unsupported capability refusals to ValueRefusal + ReceiptFormRefusal while recovering all unconsumed wrappers by move.
/// Arrange: a declaration supporting only EvmBytes20 principal IDs and a Fresh ProvisionRootAuthority request requesting ProtocolBytes64.
/// Act: invoke call_custody.
/// Assert: matches the whole expected CustodyError (ValueRefusal + ReceiptFormRefusal on HolderSeedMaterial), zero port invocations, and the moved HolderSeed SecretWrapper intact.
#[test]
fn call_custody_refuses_fresh_acceptance_violation_and_recovers_wrappers() {
    // Arrange
    let port = Arc::new(ConfigurableTestCustodyPort::new(TestPortMode::Conforming));
    let decl = CustodyMemberDeclaration::new(build_custody_member_declaration_infallible_params(
        CustodyMemberDeclarationInfallibleParamsOverrides {
            primary_principal_id_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            additional_principal_id_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    ));
    let member = build_custody_call_member(
        port.clone(),
        CustodyCallMemberOverrides {
            declaration: Some(decl),
        },
    );
    let deps = build_custody_call_deps(CustodyCallDepsOverrides {
        members: Some(BTreeMap::from([(CustodyIdentifier::Keyring, member)])),
    });
    let payload = build_custody_call_payload(CustodyCallPayloadOverrides {
        envelope: Some(CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides {
                    principal_id_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    ..Default::default()
                }),
            )),
        ))),
        ..Default::default()
    });
    let expected_unconsumed = build_custody_unconsumed_inputs(CustodyUnconsumedInputsOverrides {
        secrets: Some(vec![
            build_provision_root_authority_request(
                ProvisionRootAuthorityRequestOverrides::default(),
            )
            .holder_seed,
        ]),
        ..Default::default()
    });
    let expected_err = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::ValueRefusal),
        member_identifier: Some(Some(CustodyIdentifier::Keyring)),
        operation_kind: Some(Some(CustodyOperationKind::ProvisionRootAuthority)),
        cause: Some(CustodyCause::RefusalDetail(
            CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::HolderSeedMaterial),
                operation_kind: CustodyOperationKind::ProvisionRootAuthority,
            },
        )),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides {
                secrets: Some(vec![
                    build_provision_root_authority_request(
                        ProvisionRootAuthorityRequestOverrides::default(),
                    )
                    .holder_seed,
                ]),
                ..Default::default()
            },
        )),
    });

    // Act
    let err = poll_ready(call_custody(
        &deps,
        build_custody_call_params(CustodyCallParamsOverrides::default()),
        payload,
    ))
    .expect_err("unsupported principal form must fail accept_custody");

    // Assert
    assert_eq!(&err, &expected_err);
    assert_eq!(err.into_unconsumed_inputs(), expected_unconsumed);
    assert_eq!(port.invoke_count(), 0);
} // call_custody_refuses_fresh_acceptance_violation_and_recovers_wrappers
