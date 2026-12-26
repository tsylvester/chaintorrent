//! Unit tests covering malformed-encoding, single-use move recovery, operation-mismatch, secret-leak, and full success branches of [`super::run_identity_stage_consumer_contract`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use crate::declaration::{
    BoundIdentityOutputOverrides, IdentityCustodyCapability, IdentityStageFreshInput,
    IdentityStageInputSlot, IdentityStageInvocationEnvelope,
    IdentityStageMemberDeclarationConstructorParamsOverrides, IdentityStageOperationKind,
    IdentityStageOperationPlanParams, IdentityStageOutput, IdentityStagePayloadOverrides,
    IdentityStagePlanParametersConstructorParamsOverrides, IdentityStageUnconsumedInputs,
    PurgeRevokedDeviceFreshInputConstructorParamsOverrides, PurgeRevokedDevicePlanParamsOverrides,
    UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides,
    UpgradeCustodyInPlacePlanParamsOverrides, build_bound_identity_output,
    build_identity_stage_member_declaration, build_identity_stage_payload,
    build_identity_stage_plan_parameters, build_purge_revoked_device_fresh_input,
    build_purge_revoked_device_plan_params, build_upgrade_custody_in_place_fresh_input,
    build_upgrade_custody_in_place_plan_params,
};
use crate::error::{
    IdentityStageDisposition, IdentityStageError, IdentityStagePreEffectRefusalDetail,
    IdentityStagePreEffectRefusalParams, IdentityStageUnconsumedInputForm,
};

use super::interface_contract::{IdentityStageContractCheck, IdentityStageContractError};
use super::mock::{
    IdentityStageConsumerBaselinesOverrides, IdentityStageConsumerContractParamsOverrides,
    IdentityStageConsumerContractPayloadOverrides, IdentityStageContractCaseOverrides,
    IdentityStageContractDepsOverrides, build_identity_stage_consumer_baselines,
    build_identity_stage_consumer_contract_params, build_identity_stage_consumer_contract_payload,
    build_identity_stage_contract_case, build_identity_stage_contract_deps,
};
use super::run_identity_stage_consumer_contract;
use super::test_support::{
    ConfigurableIdentityStagePort, TestPortFault, build_all_eleven_fresh_cases,
    build_case_for_operation, build_resume_case_for_operation, build_single_op_declaration,
    distinct_idempotency_key, poll_ready,
};

/// Covers: IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, EC-04@v3, LC-13@v3, X33@v3, BRANCH-CONSUMER-CONTRACT-MALFORMED-ENCODING-VIOLATION, BRANCH-CONSUMER-CONTRACT-SINGLE-USE-RECOVERY-VIOLATION, BRANCH-CONSUMER-CONTRACT-DIAGNOSTIC-SECRET-LEAK
/// Contract: run_identity_stage_consumer_contract detects malformed-encoding acceptance, non-ValueRefusal dispositions, dropped single-use inputs, and member-error diagnostic secret leaks during malformed-encoding probes.
/// Arrange: BindIdentity declaration wired to AcceptMalformedEncoding, WrongDispositionOnMalformedEncoding, DropSingleUseOnMalformedEncoding, and LeakSecretBytesIntoMemberError ports.
/// Act: invoke run_identity_stage_consumer_contract on each faulted port with 1 sample per slot.
/// Assert: returns MalformedEncodingAccepted, MalformedEncodingWrongDisposition, SingleUseMoveRecoveryViolation, and DiagnosticSecretLeakDetected respectively.
#[test]
fn consumer_contract_detects_malformed_encoding_single_use_and_secret_leak_violations() {
    // Arrange
    let declaration = build_single_op_declaration(IdentityStageOperationKind::BindIdentity);
    let make_payload = || {
        build_identity_stage_consumer_contract_payload(
            IdentityStageConsumerContractPayloadOverrides {
                accepted_cases: Some(vec![build_case_for_operation(
                    IdentityStageOperationKind::BindIdentity,
                    1,
                )]),
                ..IdentityStageConsumerContractPayloadOverrides::default()
            },
        )
    };
    let params = build_identity_stage_consumer_contract_params(
        IdentityStageConsumerContractParamsOverrides::default(),
    );

    // Act
    let accepted_err = poll_ready(run_identity_stage_consumer_contract(
        &build_identity_stage_contract_deps(
            &ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
                declaration.clone(),
                TestPortFault::AcceptMalformedEncoding,
            )),
            &declaration,
            IdentityStageContractDepsOverrides::default(),
        ),
        params,
        make_payload(),
    ))
    .expect_err("accepting malformed encoding must fail");

    let wrong_disp_err = poll_ready(run_identity_stage_consumer_contract(
        &build_identity_stage_contract_deps(
            &ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
                declaration.clone(),
                TestPortFault::WrongDispositionOnMalformedEncoding,
            )),
            &declaration,
            IdentityStageContractDepsOverrides::default(),
        ),
        params,
        make_payload(),
    ))
    .expect_err("non-ValueRefusal on malformed encoding must fail");

    let dropped_single_use_err = poll_ready(run_identity_stage_consumer_contract(
        &build_identity_stage_contract_deps(
            &ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
                declaration.clone(),
                TestPortFault::DropSingleUseOnMalformedEncoding,
            )),
            &declaration,
            IdentityStageContractDepsOverrides::default(),
        ),
        params,
        make_payload(),
    ))
    .expect_err("dropping single-use intent on ValueRefusal must fail");

    let leak_err = poll_ready(run_identity_stage_consumer_contract(
        &build_identity_stage_contract_deps(
            &ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
                declaration.clone(),
                TestPortFault::LeakSecretBytesIntoMemberError,
            )),
            &declaration,
            IdentityStageContractDepsOverrides::default(),
        ),
        params,
        make_payload(),
    ))
    .expect_err("secret leak in member error diagnostics must fail");

    // Assert
    assert_eq!(
        accepted_err,
        IdentityStageContractError::MalformedEncodingAccepted {
            slot: IdentityStageInputSlot::Principal,
            sample_index: 0,
        }
    );
    assert_eq!(
        wrong_disp_err,
        IdentityStageContractError::MalformedEncodingWrongDisposition {
            slot: IdentityStageInputSlot::Principal,
            sample_index: 0,
            actual_disposition: IdentityStageDisposition::PreEffectFailure,
        }
    );
    assert_eq!(
        dropped_single_use_err,
        IdentityStageContractError::SingleUseMoveRecoveryViolation {
            slot: IdentityStageInputSlot::Principal,
            expected_form: IdentityStageUnconsumedInputForm::SignedIntent(
                SignedIntentFormDescriptor::EvmEip712
            ),
            actual_form: IdentityStageUnconsumedInputForm::None,
        }
    );
    assert_eq!(
        leak_err,
        IdentityStageContractError::DiagnosticSecretLeakDetected {
            check: IdentityStageContractCheck::ConsumerMalformedEncodingAndSingleUseRecovery,
        }
    );
} // consumer_contract_detects_malformed_encoding_single_use_and_secret_leak_violations

/// Covers: IW-01@v3, IW-03@v3, IW-05@v3, IW-06@v3, EC-04@v3, LC-13@v3, X33@v3, BRANCH-CONSUMER-CONTRACT-OPERATION-MISMATCH-VIOLATION
/// Contract: Operation-mismatch probe outcome verification fails closed with OperationMismatchAccepted whenever a mismatched (plan_params, fresh) probe succeeds or returns a non-ValueRefusal disposition.
/// Arrange: an Ok(output) outcome and an Err(PreEffectFailure) outcome for expected BindIdentity operation.
/// Act: evaluate super::consumer_probes::verify_operation_mismatch_probe_outcome on both violating outcomes.
/// Assert: both return Err(IdentityStageContractError::OperationMismatchAccepted { expected_operation: BindIdentity }).
#[test]
fn consumer_contract_operation_mismatch_verifier_rejects_ok_and_non_value_refusal() {
    // Arrange
    let ok_outcome = Ok(IdentityStageOutput::BoundIdentity(
        build_bound_identity_output(BoundIdentityOutputOverrides::default()),
    ));
    let wrong_disp_outcome = Err(IdentityStageError::pre_effect_refusal(
        IdentityStagePreEffectRefusalParams {
            detail: IdentityStagePreEffectRefusalDetail::LiveLeaseConflictBeforeCustody,
            unconsumed_inputs: IdentityStageUnconsumedInputs::None,
        },
    ));

    // Act
    let ok_err = super::consumer_probes::verify_operation_mismatch_probe_outcome(
        IdentityStageOperationKind::BindIdentity,
        ok_outcome,
    )
    .expect_err("Ok outcome on operation mismatch must fail");
    let disp_err = super::consumer_probes::verify_operation_mismatch_probe_outcome(
        IdentityStageOperationKind::BindIdentity,
        wrong_disp_outcome,
    )
    .expect_err("non-ValueRefusal on operation mismatch must fail");

    // Assert
    assert_eq!(
        ok_err,
        IdentityStageContractError::OperationMismatchAccepted {
            expected_operation: IdentityStageOperationKind::BindIdentity,
        }
    );
    assert_eq!(
        disp_err,
        IdentityStageContractError::OperationMismatchAccepted {
            expected_operation: IdentityStageOperationKind::BindIdentity,
        }
    );
} // consumer_contract_operation_mismatch_verifier_rejects_ok_and_non_value_refusal

/// Covers: IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, EC-04@v3, LC-13@v3, X33@v3, BRANCH-CONSUMER-CONTRACT-SUCCESS
/// Contract: run_identity_stage_consumer_contract succeeds against a compliant port across all 11 accepted operations, resume cases, all unaccepted closed descriptor refusals, all bound checks, all 13 seeded protocol-products malformed-encoding generators, single-use move recoveries, operation-mismatch probes, and secret-free diagnostics.
/// Arrange: full 11-operation declaration, compliant port, all 11 accepted fresh cases, 2 resume cases, all 4 baselines, and malformed_samples_per_slot = 2.
/// Act: invoke run_identity_stage_consumer_contract.
/// Assert: returns Ok with accepted_cases_verified == 11, resume_cases_verified == 2, unaccepted_variants_refused > 0, bound_checks_verified >= 8, malformed_samples_refused >= 26, and single_use_recoveries_verified >= 27.
#[test]
fn consumer_contract_succeeds_across_all_operations_bounds_and_thirteen_malformed_generators() {
    // Arrange
    let declaration = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let call_deps = ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
        declaration.clone(),
        TestPortFault::None,
    ));
    let deps = build_identity_stage_contract_deps(
        &call_deps,
        &declaration,
        IdentityStageContractDepsOverrides::default(),
    );
    let payload = build_identity_stage_consumer_contract_payload(
        IdentityStageConsumerContractPayloadOverrides {
            accepted_cases: Some(build_all_eleven_fresh_cases()),
            accepted_resume_cases: Some(vec![
                build_resume_case_for_operation(IdentityStageOperationKind::BindIdentity, 1),
                build_resume_case_for_operation(IdentityStageOperationKind::RotateAuthority, 11),
            ]),
            baselines: None,
        },
    );

    // Act
    let summary = poll_ready(run_identity_stage_consumer_contract(
        &deps,
        build_identity_stage_consumer_contract_params(
            IdentityStageConsumerContractParamsOverrides {
                malformed_samples_per_slot: Some(2),
                ..IdentityStageConsumerContractParamsOverrides::default()
            },
        ),
        payload,
    ))
    .expect("compliant member must pass full consumer contract");

    // Assert
    assert_eq!(summary.accepted_cases_verified, 11);
    assert_eq!(summary.resume_cases_verified, 2);
    assert!(summary.unaccepted_variants_refused > 0);
    assert!(summary.bound_checks_verified >= 8);
    assert!(summary.malformed_samples_refused >= 26);
    assert!(summary.single_use_recoveries_verified >= 27);
} // consumer_contract_succeeds_across_all_operations_bounds_and_thirteen_malformed_generators

/// Covers: IW-02@v3, IW-04@v3, EC-04@v3, LC-13@v3, BRANCH-CONSUMER-CONTRACT-SUCCESS
/// Contract: run_identity_stage_consumer_contract enforces declared bounds on PurgeRevokedDeviceLocalState and UpgradeCustodyInPlace for ChainPq-only member declarations using ProtocolBytes64 principals.
/// Arrange: ChainPq-only declaration accepting PurgeRevokedDeviceLocalState and UpgradeCustodyInPlace, wired compliant port, and matching ChainPq accepted fresh cases.
/// Act: invoke run_identity_stage_consumer_contract.
/// Assert: returns Ok with accepted_cases_verified == 2 and bound_checks_verified >= 7.
#[test]
fn consumer_contract_enforces_declared_bounds_for_chain_pq_declarations() {
    // Arrange
    let declaration = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_operations: Some(BTreeSet::from([
                IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
                IdentityStageOperationKind::UpgradeCustodyInPlace,
            ])),
            accepted_chain_forms: Some(BTreeSet::from([SuiteChainFormsIdentifier::ChainPq])),
            ..IdentityStageMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let call_deps = ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
        declaration.clone(),
        TestPortFault::None,
    ));
    let deps = build_identity_stage_contract_deps(
        &call_deps,
        &declaration,
        IdentityStageContractDepsOverrides::default(),
    );
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let purge_case = build_identity_stage_contract_case(IdentityStageContractCaseOverrides {
        plan_params: Some(build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                required_custody_capabilities: Some(BTreeSet::from([
                    IdentityCustodyCapability::EnvelopeKey,
                    IdentityCustodyCapability::DeviceRole,
                ])),
                operation_params: Some(
                    IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                        build_purge_revoked_device_plan_params(
                            PurgeRevokedDevicePlanParamsOverrides::default(),
                        ),
                    ),
                ),
                ..IdentityStagePlanParametersConstructorParamsOverrides::default()
            },
        )),
        payload: Some(build_identity_stage_payload(
            IdentityStagePayloadOverrides {
                idempotency_key: Some(distinct_idempotency_key(41)),
                envelope: Some(IdentityStageInvocationEnvelope::Fresh(Box::new(
                    IdentityStageFreshInput::PurgeRevokedDeviceLocalState(
                        build_purge_revoked_device_fresh_input(
                            PurgeRevokedDeviceFreshInputConstructorParamsOverrides {
                                principal: Some(pq_principal.clone()),
                                ..PurgeRevokedDeviceFreshInputConstructorParamsOverrides::default()
                            },
                        ),
                    ),
                ))),
            },
        )),
    });
    let upgrade_case = build_identity_stage_contract_case(IdentityStageContractCaseOverrides {
        plan_params: Some(build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                required_custody_capabilities: Some(BTreeSet::from([
                    IdentityCustodyCapability::EnvelopeKey,
                    IdentityCustodyCapability::InPlaceUpgrade,
                ])),
                operation_params: Some(IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                    build_upgrade_custody_in_place_plan_params(
                        UpgradeCustodyInPlacePlanParamsOverrides::default(),
                    ),
                )),
                ..IdentityStagePlanParametersConstructorParamsOverrides::default()
            },
        )),
        payload: Some(build_identity_stage_payload(
            IdentityStagePayloadOverrides {
                idempotency_key: Some(distinct_idempotency_key(42)),
                envelope: Some(IdentityStageInvocationEnvelope::Fresh(Box::new(
                    IdentityStageFreshInput::UpgradeCustodyInPlace(
                        build_upgrade_custody_in_place_fresh_input(
                            UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides {
                                principal: Some(pq_principal),
                                ..UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides::default(
                                )
                            },
                        ),
                    ),
                ))),
            },
        )),
    });
    let empty_baselines =
        build_identity_stage_consumer_baselines(IdentityStageConsumerBaselinesOverrides {
            bind_identity: Some(None),
            register_envelope_keys: Some(None),
            coordinate_q17g_pairing: Some(None),
            rotate_authority: Some(None),
        });

    // Act
    let summary = poll_ready(run_identity_stage_consumer_contract(
        &deps,
        build_identity_stage_consumer_contract_params(
            IdentityStageConsumerContractParamsOverrides::default(),
        ),
        build_identity_stage_consumer_contract_payload(
            IdentityStageConsumerContractPayloadOverrides {
                accepted_cases: Some(vec![purge_case, upgrade_case]),
                accepted_resume_cases: Some(Vec::new()),
                baselines: Some(empty_baselines),
            },
        ),
    ))
    .expect("ChainPq declaration must pass declared-bound checks");

    // Assert
    assert_eq!(summary.accepted_cases_verified, 2);
    assert!(summary.bound_checks_verified >= 7);
} // consumer_contract_enforces_declared_bounds_for_chain_pq_declarations
