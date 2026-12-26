//! Unit tests covering all four [`super::run_lifecycle_consumer_contract`] branches (`SI-06`, `IC-03`).

use std::collections::BTreeMap;

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseWrapperError,
};

use crate::declaration::{
    LifecycleAuthorizationSlotForm, LifecycleDeclarationError, LifecycleHostPlatform,
    LifecycleIdentifier, LifecycleLockScopeAdmission, LifecycleMemberDeclarationParamsOverrides,
    LifecycleOperationKind, LifecyclePrincipalWidthAdmission, LifecyclePrivilegeScopeAdmission,
    VERSIONED_EVM_AUTHORIZATION_ENCODED_BYTES, build_lifecycle_member_declaration,
};
use crate::error::LifecycleDisposition;

use super::test_harness::{
    HarnessLifecyclePort, HarnessMode, build_single_member_deps, poll_ready,
};
use super::{
    LifecycleCallDepsOverrides, LifecycleConsumerContractFn,
    LifecycleConsumerContractParamsOverrides, LifecycleConsumerContractPayloadOverrides,
    LifecycleContractCheck, LifecycleContractError, LifecycleContractRegressionCaseOverrides,
    LifecycleRegisteredMemberOverrides, MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM,
    build_lifecycle_call_deps, build_lifecycle_consumer_contract_params,
    build_lifecycle_consumer_contract_payload, build_lifecycle_contract_regression_case,
    build_lifecycle_registered_member, run_lifecycle_consumer_contract,
};

/// Covers: SI-06@v2, IC-03@v2, BRANCH-CONSUMER-CONTRACT-PRECONDITION-REFUSAL
/// Contract: run_lifecycle_consumer_contract refuses zero and above-maximum cases_per_form with CasesPerFormOutOfBounds and refuses missing or miskeyed members with UnregisteredContractMember ahead of any port call.
/// Arrange: Normal Systemd deps, empty deps, miskeyed deps, and params with cases_per_form = 0, MAX + 1, and 1.
/// Act: invoke run_lifecycle_consumer_contract across zero cases, over-max cases, missing member, and miskeyed member.
/// Assert: out-of-range counts return exact CasesPerFormOutOfBounds and missing/miskeyed registrations return exact UnregisteredContractMember.
#[test]
fn consumer_contract_refuses_precondition_violations() -> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let runner: LifecycleConsumerContractFn = run_lifecycle_consumer_contract;
    let decl =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides::default());
    let valid_deps = build_single_member_deps(decl, HarnessMode::Normal);
    let empty_deps = build_lifecycle_call_deps(LifecycleCallDepsOverrides::default());
    let launchd_decl =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
            identifier: Some(LifecycleIdentifier::Launchd),
            host_platform: Some(LifecycleHostPlatform::MacOs),
            ..Default::default()
        });
    let mut miskeyed = BTreeMap::new();
    let _ = miskeyed.insert(
        LifecycleIdentifier::Systemd,
        build_lifecycle_registered_member(
            Box::new(HarnessLifecyclePort::new(
                launchd_decl.clone(),
                HarnessMode::Normal,
            )),
            LifecycleRegisteredMemberOverrides {
                declaration: Some(launchd_decl),
            },
        ),
    );
    let miskeyed_deps = build_lifecycle_call_deps(LifecycleCallDepsOverrides {
        members: Some(miskeyed),
    });
    let payload = build_lifecycle_consumer_contract_payload(
        LifecycleConsumerContractPayloadOverrides::default(),
    );

    // Act
    let zero_res = poll_ready(runner(
        &valid_deps,
        build_lifecycle_consumer_contract_params(LifecycleConsumerContractParamsOverrides {
            cases_per_form: Some(0),
            ..Default::default()
        }),
        payload.clone(),
    ))?;
    let over_res = poll_ready(runner(
        &valid_deps,
        build_lifecycle_consumer_contract_params(LifecycleConsumerContractParamsOverrides {
            cases_per_form: Some(MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM + 1),
            ..Default::default()
        }),
        payload.clone(),
    ))?;
    let missing_res = poll_ready(runner(
        &empty_deps,
        build_lifecycle_consumer_contract_params(LifecycleConsumerContractParamsOverrides {
            cases_per_form: Some(1),
            ..Default::default()
        }),
        payload.clone(),
    ))?;
    let miskeyed_res = poll_ready(runner(
        &miskeyed_deps,
        build_lifecycle_consumer_contract_params(LifecycleConsumerContractParamsOverrides {
            cases_per_form: Some(1),
            ..Default::default()
        }),
        payload,
    ))?;

    // Assert
    assert_eq!(
        zero_res,
        Err(LifecycleContractError::CasesPerFormOutOfBounds {
            cases_per_form: 0,
            max_cases_per_form: MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM,
        })
    );
    assert_eq!(
        over_res,
        Err(LifecycleContractError::CasesPerFormOutOfBounds {
            cases_per_form: MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM + 1,
            max_cases_per_form: MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM,
        })
    );
    assert_eq!(
        missing_res,
        Err(LifecycleContractError::UnregisteredContractMember {
            identifier: LifecycleIdentifier::Systemd,
        })
    );
    assert_eq!(
        miskeyed_res,
        Err(LifecycleContractError::UnregisteredContractMember {
            identifier: LifecycleIdentifier::Systemd,
        })
    );
    Ok(())
} // consumer_contract_refuses_precondition_violations

/// Covers: SI-06@v2, IC-03@v2, BRANCH-CONSUMER-CONTRACT-REGRESSION-CASE-INVALID
/// Contract: run_lifecycle_consumer_contract validates all regression cases in payload order ahead of invoking call_lifecycle or port.invoke, returning InvalidRegressionCase on field-shape conflicts and single-use wrapper constructor refusals.
/// Arrange: Normal Systemd deps plus invalid regression cases for Absent-slot bytes, None-bytes wrapper form, and wrapper declared_byte_length refusal.
/// Act: invoke run_lifecycle_consumer_contract for each invalid regression case.
/// Assert: returns exact InvalidRegressionCase with declaration_error: None on shape conflicts and Some(_) on constructor refusal.
#[test]
fn consumer_contract_refuses_invalid_regression_cases_before_dispatch()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let decl =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides::default());
    let deps = build_single_member_deps(decl, HarnessMode::Normal);
    let params =
        build_lifecycle_consumer_contract_params(LifecycleConsumerContractParamsOverrides {
            cases_per_form: Some(1),
            ..Default::default()
        });
    let absent_with_bytes =
        build_lifecycle_contract_regression_case(LifecycleContractRegressionCaseOverrides {
            check: Some(LifecycleContractCheck::ConsumerUnacceptedDescriptorRefused),
            authorization_slot: Some(LifecycleAuthorizationSlotForm::Absent),
            raw_authorization_bytes: Some(Some(vec![9_u8; 4])),
            ..Default::default()
        });
    let form_without_bytes =
        build_lifecycle_contract_regression_case(LifecycleContractRegressionCaseOverrides {
            check: Some(LifecycleContractCheck::ConsumerMalformedEncodingRefused),
            raw_authorization_bytes: Some(None),
            authorization_single_use_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 4,
            })),
            ..Default::default()
        });
    let wrapper_len_mismatch =
        build_lifecycle_contract_regression_case(LifecycleContractRegressionCaseOverrides {
            check: Some(LifecycleContractCheck::ConsumerOutOfBoundsPayloadRefused),
            authorization_single_use_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 2,
            })),
            ..Default::default()
        });

    // Act
    let absent_err = poll_ready(run_lifecycle_consumer_contract(
        &deps,
        params,
        build_lifecycle_consumer_contract_payload(LifecycleConsumerContractPayloadOverrides {
            regression_cases: Some(vec![absent_with_bytes]),
            ..Default::default()
        }),
    ))?;
    let form_err = poll_ready(run_lifecycle_consumer_contract(
        &deps,
        params,
        build_lifecycle_consumer_contract_payload(LifecycleConsumerContractPayloadOverrides {
            regression_cases: Some(vec![form_without_bytes]),
            ..Default::default()
        }),
    ))?;
    let wrapper_err = poll_ready(run_lifecycle_consumer_contract(
        &deps,
        params,
        build_lifecycle_consumer_contract_payload(LifecycleConsumerContractPayloadOverrides {
            regression_cases: Some(vec![wrapper_len_mismatch]),
            ..Default::default()
        }),
    ))?;

    // Assert
    assert_eq!(
        absent_err,
        Err(LifecycleContractError::InvalidRegressionCase {
            check: LifecycleContractCheck::ConsumerUnacceptedDescriptorRefused,
            declaration_error: None,
        })
    );
    assert_eq!(
        form_err,
        Err(LifecycleContractError::InvalidRegressionCase {
            check: LifecycleContractCheck::ConsumerMalformedEncodingRefused,
            declaration_error: None,
        })
    );
    assert_eq!(
        wrapper_err,
        Err(LifecycleContractError::InvalidRegressionCase {
            check: LifecycleContractCheck::ConsumerOutOfBoundsPayloadRefused,
            declaration_error: Some(LifecycleDeclarationError::SingleUseWrapper(
                SingleUseWrapperError::ByteLengthMismatch {
                    declared_byte_length: 2,
                    actual_byte_length: VERSIONED_EVM_AUTHORIZATION_ENCODED_BYTES,
                },
            )),
        })
    );
    Ok(())
} // consumer_contract_refuses_invalid_regression_cases_before_dispatch

/// Covers: SI-06@v2, IC-03@v2, BRANCH-CONSUMER-CONTRACT-VIOLATION
/// Contract: run_lifecycle_consumer_contract detects accepted-form failures, direct port.invoke unaccepted-descriptor acceptance, out-of-bounds/malformed acceptance, relational-mismatch acceptance, execution-scope/resume acceptance, and dropped single-use authorization recovery, capturing minimal reproducible regression cases.
/// Arrange: narrow-scope Systemd member declarations paired with six fault-injecting harness modes covering every consumer-contract check category.
/// Act: invoke run_lifecycle_consumer_contract across all six fault modes with cases_per_form = 1 and replay one captured minimal regression case.
/// Assert: each fault mode fails under its exact expected LifecycleContractCheck and LifecycleContractError variant with Some(minimal_case), and replaying the captured case reproduces the violation.
#[test]
fn consumer_contract_detects_every_refusal_and_recovery_violation()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let narrow_decl =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
            privilege_admission: Some(LifecyclePrivilegeScopeAdmission::UserPersistentOnly),
            lock_admission: Some(LifecycleLockScopeAdmission::UserPrincipalSingleInstanceOnly),
            principal_admission: Some(LifecyclePrincipalWidthAdmission::EvmBytes20Only),
            ..Default::default()
        });
    let params =
        build_lifecycle_consumer_contract_params(LifecycleConsumerContractParamsOverrides {
            cases_per_form: Some(1),
            ..Default::default()
        });
    let payload = build_lifecycle_consumer_contract_payload(
        LifecycleConsumerContractPayloadOverrides::default(),
    );

    // Act
    let accepted_fail = poll_ready(run_lifecycle_consumer_contract(
        &build_single_member_deps(
            narrow_decl.clone(),
            HarnessMode::FailOperation(LifecycleOperationKind::InstallService),
        ),
        params,
        payload.clone(),
    ))?;
    let descriptor_fail = poll_ready(run_lifecycle_consumer_contract(
        &build_single_member_deps(narrow_decl.clone(), HarnessMode::AcceptUnacceptedDescriptor),
        params,
        payload.clone(),
    ))?;
    let malformed_fail = poll_ready(run_lifecycle_consumer_contract(
        &build_single_member_deps(narrow_decl.clone(), HarnessMode::AcceptMalformedInput),
        params,
        payload.clone(),
    ))?;
    let relational_fail = poll_ready(run_lifecycle_consumer_contract(
        &build_single_member_deps(narrow_decl.clone(), HarnessMode::AcceptRelationalMismatch),
        params,
        payload.clone(),
    ))?;
    let scope_fail = poll_ready(run_lifecycle_consumer_contract(
        &build_single_member_deps(
            narrow_decl.clone(),
            HarnessMode::AcceptWrongScopeOrResumeInspection,
        ),
        params,
        payload.clone(),
    ))?;
    let recovery_fail = poll_ready(run_lifecycle_consumer_contract(
        &build_single_member_deps(narrow_decl.clone(), HarnessMode::DropAuthorizationOnRefusal),
        params,
        payload,
    ))?;

    let extract_minimal_case = |res: &super::LifecycleConsumerContractReturn| match res {
        Err(
            LifecycleContractError::UnexpectedCallDisposition {
                minimal_case: Some(case),
                ..
            }
            | LifecycleContractError::MissingSingleUseAuthorizationRecovery {
                minimal_case: Some(case),
                ..
            },
        ) => Ok(case.clone()),
        other => Err(format!(
            "expected contract violation with minimal_case, got {other:?}"
        )),
    };
    let accepted_case = extract_minimal_case(&accepted_fail)?;
    let descriptor_case = extract_minimal_case(&descriptor_fail)?;
    let malformed_case = extract_minimal_case(&malformed_fail)?;
    let captured_relational = extract_minimal_case(&relational_fail)?;
    let scope_case = extract_minimal_case(&scope_fail)?;
    let recovery_case = extract_minimal_case(&recovery_fail)?;
    let replay_relational = poll_ready(run_lifecycle_consumer_contract(
        &build_single_member_deps(narrow_decl, HarnessMode::AcceptRelationalMismatch),
        params,
        build_lifecycle_consumer_contract_payload(LifecycleConsumerContractPayloadOverrides {
            regression_cases: Some(vec![captured_relational.clone()]),
            ..Default::default()
        }),
    ))?;

    // Assert
    assert_eq!(
        accepted_fail,
        Err(LifecycleContractError::UnexpectedCallDisposition {
            member: LifecycleIdentifier::Systemd,
            check: LifecycleContractCheck::ConsumerAcceptedFormsAndBoundsSucceed,
            actual_disposition: Some(LifecycleDisposition::PreEffectFailure),
            actual_refusal_kind: None,
            minimal_case: Some(accepted_case),
        })
    );
    assert_eq!(
        descriptor_fail,
        Err(LifecycleContractError::UnexpectedCallDisposition {
            member: LifecycleIdentifier::Systemd,
            check: LifecycleContractCheck::ConsumerUnacceptedDescriptorRefused,
            actual_disposition: None,
            actual_refusal_kind: None,
            minimal_case: Some(descriptor_case),
        })
    );
    assert_eq!(
        malformed_fail,
        Err(LifecycleContractError::UnexpectedCallDisposition {
            member: LifecycleIdentifier::Systemd,
            check: LifecycleContractCheck::ConsumerOutOfBoundsPayloadRefused,
            actual_disposition: None,
            actual_refusal_kind: None,
            minimal_case: Some(malformed_case),
        })
    );
    let expected_relational_err = Err(LifecycleContractError::UnexpectedCallDisposition {
        member: LifecycleIdentifier::Systemd,
        check: LifecycleContractCheck::ConsumerRelationalMismatchRefused,
        actual_disposition: None,
        actual_refusal_kind: None,
        minimal_case: Some(captured_relational),
    });
    assert_eq!(relational_fail, expected_relational_err);
    assert_eq!(replay_relational, expected_relational_err);
    assert_eq!(
        scope_fail,
        Err(LifecycleContractError::UnexpectedCallDisposition {
            member: LifecycleIdentifier::Systemd,
            check: LifecycleContractCheck::ConsumerExecutionScopeOrResumeRefused,
            actual_disposition: None,
            actual_refusal_kind: None,
            minimal_case: Some(scope_case),
        })
    );
    assert_eq!(
        recovery_fail,
        Err(
            LifecycleContractError::MissingSingleUseAuthorizationRecovery {
                member: LifecycleIdentifier::Systemd,
                check: LifecycleContractCheck::ConsumerSingleUseRecoveryPreserved,
                disposition: LifecycleDisposition::ValueRefusal,
                minimal_case: Some(recovery_case),
            }
        )
    );
    Ok(())
} // consumer_contract_detects_every_refusal_and_recovery_violation

/// Covers: SI-06@v2, IC-03@v2, BRANCH-CONSUMER-CONTRACT-SUCCESS
/// Contract: run_lifecycle_consumer_contract verifies accepted single-slot/relational/boundary forms, unaccepted descriptors and single-use wrapper forms across both call_lifecycle and direct port.invoke, out-of-bounds wire fixtures, malformed encodings, relational mismatches, execution-scope/resume refusals, and single-use recovery.
/// Arrange: a constrained-scope Normal Systemd member (so unaccepted privilege, lock, and principal-width variants are all exercised) plus one valid regression fixture.
/// Act: invoke run_lifecycle_consumer_contract with cases_per_form = 2.
/// Assert: returns Ok with member == Systemd, accepted_cases_verified > 10, and refusal_cases_verified > 30.
#[test]
fn consumer_contract_succeeds_across_accepted_bounds_and_all_refusal_classes()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let narrow_decl =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
            privilege_admission: Some(LifecyclePrivilegeScopeAdmission::UserPersistentOnly),
            lock_admission: Some(LifecycleLockScopeAdmission::UserPrincipalSingleInstanceOnly),
            principal_admission: Some(LifecyclePrincipalWidthAdmission::EvmBytes20Only),
            ..Default::default()
        });
    let deps = build_single_member_deps(narrow_decl, HarnessMode::Normal);
    let params =
        build_lifecycle_consumer_contract_params(LifecycleConsumerContractParamsOverrides {
            cases_per_form: Some(2),
            ..Default::default()
        });
    let regression =
        build_lifecycle_contract_regression_case(LifecycleContractRegressionCaseOverrides {
            check: Some(LifecycleContractCheck::ConsumerAcceptedFormsAndBoundsSucceed),
            ..Default::default()
        });
    let payload =
        build_lifecycle_consumer_contract_payload(LifecycleConsumerContractPayloadOverrides {
            regression_cases: Some(vec![regression]),
            ..Default::default()
        });

    // Act
    let summary = poll_ready(run_lifecycle_consumer_contract(&deps, params, payload))??;

    // Assert
    assert_eq!(summary.member, LifecycleIdentifier::Systemd);
    assert!(summary.accepted_cases_verified > 10);
    assert!(summary.refusal_cases_verified > 30);
    Ok(())
} // consumer_contract_succeeds_across_accepted_bounds_and_all_refusal_classes
