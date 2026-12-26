//! Unit tests covering all four [`super::run_lifecycle_producer_contract`] branches (`SI-06`, `IC-03`).

use std::collections::BTreeMap;

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseWrapperError,
};

use crate::declaration::{
    LifecycleAuthorizationSlotForm, LifecycleDeclarationError, LifecycleHostPlatform,
    LifecycleIdentifier, LifecycleMemberDeclarationParamsOverrides, LifecycleOperationKind,
    VERSIONED_EVM_AUTHORIZATION_ENCODED_BYTES, build_lifecycle_member_declaration,
};
use crate::error::{LifecycleDisposition, LifecycleRefusalKind};

use super::test_harness::{
    HarnessLifecyclePort, HarnessMode, build_single_member_deps, poll_ready,
};
use super::{
    LifecycleCallDepsOverrides, LifecycleContractCheck, LifecycleContractError,
    LifecycleContractRegressionCaseOverrides, LifecycleProducerContractFn,
    LifecycleProducerContractParamsOverrides, LifecycleProducerContractPayloadOverrides,
    LifecycleRegisteredMemberOverrides, MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM,
    build_lifecycle_call_deps, build_lifecycle_contract_regression_case,
    build_lifecycle_producer_contract_params, build_lifecycle_producer_contract_payload,
    build_lifecycle_registered_member, run_lifecycle_producer_contract,
};

/// Covers: SI-06@v2, IC-03@v2, BRANCH-PRODUCER-CONTRACT-PRECONDITION-REFUSAL
/// Contract: run_lifecycle_producer_contract refuses zero and above-maximum cases_per_form with CasesPerFormOutOfBounds and refuses missing or miskeyed member registrations with UnregisteredContractMember ahead of any port call.
/// Arrange: valid Systemd deps, empty deps, miskeyed deps (Launchd declaration under Systemd key), and params with cases_per_form = 0, MAX + 1, and valid count = 1.
/// Act: invoke run_lifecycle_producer_contract across zero cases, over-max cases, missing member, and miskeyed member.
/// Assert: out-of-range counts return exact CasesPerFormOutOfBounds and missing/miskeyed registrations return exact UnregisteredContractMember.
#[test]
fn producer_contract_refuses_precondition_violations() -> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let runner: LifecycleProducerContractFn = run_lifecycle_producer_contract;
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
    let payload = build_lifecycle_producer_contract_payload(
        LifecycleProducerContractPayloadOverrides::default(),
    );

    // Act
    let zero_res = poll_ready(runner(
        &valid_deps,
        build_lifecycle_producer_contract_params(LifecycleProducerContractParamsOverrides {
            cases_per_form: Some(0),
            ..Default::default()
        }),
        payload.clone(),
    ))?;
    let over_res = poll_ready(runner(
        &valid_deps,
        build_lifecycle_producer_contract_params(LifecycleProducerContractParamsOverrides {
            cases_per_form: Some(MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM + 1),
            ..Default::default()
        }),
        payload.clone(),
    ))?;
    let missing_res = poll_ready(runner(
        &empty_deps,
        build_lifecycle_producer_contract_params(LifecycleProducerContractParamsOverrides {
            cases_per_form: Some(1),
            ..Default::default()
        }),
        payload.clone(),
    ))?;
    let miskeyed_res = poll_ready(runner(
        &miskeyed_deps,
        build_lifecycle_producer_contract_params(LifecycleProducerContractParamsOverrides {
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
} // producer_contract_refuses_precondition_violations

/// Covers: SI-06@v2, IC-03@v2, BRANCH-PRODUCER-CONTRACT-REGRESSION-CASE-INVALID
/// Contract: run_lifecycle_producer_contract validates all regression cases in payload order ahead of invoking call_lifecycle, returning InvalidRegressionCase for Absent-slot bytes, None-bytes explicit wrapper form, and single-use wrapper constructor refusal.
/// Arrange: Normal Systemd deps plus three invalid regression cases covering Absent-slot with raw_authorization_bytes, authorization_single_use_form without raw_authorization_bytes, and mismatched declared_byte_length on explicit single_use_form.
/// Act: invoke run_lifecycle_producer_contract for each invalid regression case.
/// Assert: field-shape conflicts return InvalidRegressionCase with declaration_error: None and constructor refusal returns InvalidRegressionCase with declaration_error: Some(_).
#[test]
fn producer_contract_refuses_invalid_regression_cases_before_dispatch()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let decl =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides::default());
    let deps = build_single_member_deps(decl, HarnessMode::Normal);
    let params =
        build_lifecycle_producer_contract_params(LifecycleProducerContractParamsOverrides {
            cases_per_form: Some(1),
            ..Default::default()
        });
    let absent_with_bytes =
        build_lifecycle_contract_regression_case(LifecycleContractRegressionCaseOverrides {
            check: Some(LifecycleContractCheck::ProducerAcceptedCallSucceeds),
            authorization_slot: Some(LifecycleAuthorizationSlotForm::Absent),
            raw_authorization_bytes: Some(Some(vec![1_u8; 4])),
            ..Default::default()
        });
    let form_without_bytes =
        build_lifecycle_contract_regression_case(LifecycleContractRegressionCaseOverrides {
            check: Some(LifecycleContractCheck::ProducerOutcomeFormAndInheritance),
            raw_authorization_bytes: Some(None),
            authorization_single_use_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 8,
            })),
            ..Default::default()
        });
    let wrapper_len_mismatch =
        build_lifecycle_contract_regression_case(LifecycleContractRegressionCaseOverrides {
            check: Some(LifecycleContractCheck::ProducerSettledSlotRoundTrip),
            authorization_single_use_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 1,
            })),
            ..Default::default()
        });

    // Act
    let absent_err = poll_ready(run_lifecycle_producer_contract(
        &deps,
        params,
        build_lifecycle_producer_contract_payload(LifecycleProducerContractPayloadOverrides {
            regression_cases: Some(vec![absent_with_bytes]),
            ..Default::default()
        }),
    ))?;
    let form_err = poll_ready(run_lifecycle_producer_contract(
        &deps,
        params,
        build_lifecycle_producer_contract_payload(LifecycleProducerContractPayloadOverrides {
            regression_cases: Some(vec![form_without_bytes]),
            ..Default::default()
        }),
    ))?;
    let wrapper_err = poll_ready(run_lifecycle_producer_contract(
        &deps,
        params,
        build_lifecycle_producer_contract_payload(LifecycleProducerContractPayloadOverrides {
            regression_cases: Some(vec![wrapper_len_mismatch]),
            ..Default::default()
        }),
    ))?;

    // Assert
    assert_eq!(
        absent_err,
        Err(LifecycleContractError::InvalidRegressionCase {
            check: LifecycleContractCheck::ProducerAcceptedCallSucceeds,
            declaration_error: None,
        })
    );
    assert_eq!(
        form_err,
        Err(LifecycleContractError::InvalidRegressionCase {
            check: LifecycleContractCheck::ProducerOutcomeFormAndInheritance,
            declaration_error: None,
        })
    );
    assert_eq!(
        wrapper_err,
        Err(LifecycleContractError::InvalidRegressionCase {
            check: LifecycleContractCheck::ProducerSettledSlotRoundTrip,
            declaration_error: Some(LifecycleDeclarationError::SingleUseWrapper(
                SingleUseWrapperError::ByteLengthMismatch {
                    declared_byte_length: 1,
                    actual_byte_length: VERSIONED_EVM_AUTHORIZATION_ENCODED_BYTES,
                },
            )),
        })
    );
    Ok(())
} // producer_contract_refuses_invalid_regression_cases_before_dispatch

/// Covers: SI-06@v2, IC-03@v2, BRANCH-PRODUCER-CONTRACT-VIOLATION
/// Contract: run_lifecycle_producer_contract detects unexpected call failures and malformed/wrong-form outcomes, capturing a reproducible minimal LifecycleContractRegressionCase that replays cleanly into the same failure.
/// Arrange: Systemd deps configured with FailOperation(InstallService) and EmitWrongOutcomeForm, with cases_per_form = 1.
/// Act: invoke run_lifecycle_producer_contract on each faulty port, then replay the captured minimal_case back into run_lifecycle_producer_contract.
/// Assert: both runs fail with UnexpectedCallDisposition (ProducerAcceptedCallSucceeds) carrying Some(minimal_case), and replaying minimal_case reproduces the same check failure.
#[test]
fn producer_contract_detects_violations_and_captures_reproducible_regression_case()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let decl =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides::default());
    let failing_deps = build_single_member_deps(
        decl.clone(),
        HarnessMode::FailOperation(LifecycleOperationKind::InstallService),
    );
    let bad_outcome_deps = build_single_member_deps(decl, HarnessMode::EmitWrongOutcomeForm);
    let params =
        build_lifecycle_producer_contract_params(LifecycleProducerContractParamsOverrides {
            cases_per_form: Some(1),
            ..Default::default()
        });
    let payload = build_lifecycle_producer_contract_payload(
        LifecycleProducerContractPayloadOverrides::default(),
    );

    // Act
    let fail_err = poll_ready(run_lifecycle_producer_contract(
        &failing_deps,
        params,
        payload.clone(),
    ))?;
    let outcome_err = poll_ready(run_lifecycle_producer_contract(
        &bad_outcome_deps,
        params,
        payload,
    ))?;

    let captured_case = match &fail_err {
        Err(LifecycleContractError::UnexpectedCallDisposition {
            minimal_case: Some(case),
            ..
        }) => case.clone(),
        other => {
            return Err(
                format!("expected ProducerAcceptedCallSucceeds failure, got {other:?}").into(),
            );
        }
    };
    let outcome_case = match &outcome_err {
        Err(LifecycleContractError::UnexpectedCallDisposition {
            minimal_case: Some(case),
            ..
        }) => case.clone(),
        other => {
            return Err(format!(
                "expected wrong-outcome ProducerAcceptedCallSucceeds failure, got {other:?}"
            )
            .into());
        }
    };
    let replay_err = poll_ready(run_lifecycle_producer_contract(
        &failing_deps,
        params,
        build_lifecycle_producer_contract_payload(LifecycleProducerContractPayloadOverrides {
            regression_cases: Some(vec![captured_case.clone()]),
            ..Default::default()
        }),
    ))?;

    // Assert
    assert_eq!(
        fail_err,
        Err(LifecycleContractError::UnexpectedCallDisposition {
            member: LifecycleIdentifier::Systemd,
            check: LifecycleContractCheck::ProducerAcceptedCallSucceeds,
            actual_disposition: Some(LifecycleDisposition::PreEffectFailure),
            actual_refusal_kind: None,
            minimal_case: Some(captured_case.clone()),
        })
    );
    assert_eq!(
        outcome_err,
        Err(LifecycleContractError::UnexpectedCallDisposition {
            member: LifecycleIdentifier::Systemd,
            check: LifecycleContractCheck::ProducerAcceptedCallSucceeds,
            actual_disposition: Some(LifecycleDisposition::ValueRefusal),
            actual_refusal_kind: Some(LifecycleRefusalKind::ReceiptFormRefusal),
            minimal_case: Some(outcome_case),
        })
    );
    assert_eq!(
        replay_err,
        Err(LifecycleContractError::UnexpectedCallDisposition {
            member: LifecycleIdentifier::Systemd,
            check: LifecycleContractCheck::ProducerAcceptedCallSucceeds,
            actual_disposition: Some(LifecycleDisposition::PreEffectFailure),
            actual_refusal_kind: None,
            minimal_case: Some(captured_case),
        })
    );
    Ok(())
} // producer_contract_detects_violations_and_captures_reproducible_regression_case

/// Covers: SI-06@v2, IC-03@v2, BRANCH-PRODUCER-CONTRACT-SUCCESS
/// Contract: run_lifecycle_producer_contract replays valid regression cases and executes seeded proptest cycles across every accepted form and operation in lifecycle prerequisite sequence, verifying outcome receipt decoding, inherited fields, and SettledOutputSlot round-trip conformance.
/// Arrange: Normal Systemd deps, cases_per_form = 2, and one valid persisted regression fixture.
/// Act: invoke run_lifecycle_producer_contract and inspect the returned LifecycleProducerContractSuccessReturn.
/// Assert: returns Ok with member == Systemd and cases_verified exceeding the regression case plus all accepted lifecycle prerequisite cycles.
#[test]
fn producer_contract_succeeds_across_regression_replay_and_all_accepted_forms()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let decl =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides::default());
    let deps = build_single_member_deps(decl, HarnessMode::Normal);
    let params =
        build_lifecycle_producer_contract_params(LifecycleProducerContractParamsOverrides {
            cases_per_form: Some(2),
            ..Default::default()
        });
    let regression = build_lifecycle_contract_regression_case(
        LifecycleContractRegressionCaseOverrides::default(),
    );
    let payload =
        build_lifecycle_producer_contract_payload(LifecycleProducerContractPayloadOverrides {
            regression_cases: Some(vec![regression]),
            ..Default::default()
        });

    // Act
    let summary = poll_ready(run_lifecycle_producer_contract(&deps, params, payload))??;

    // Assert
    assert_eq!(summary.member, LifecycleIdentifier::Systemd);
    assert!(summary.cases_verified > 16);
    Ok(())
} // producer_contract_succeeds_across_regression_replay_and_all_accepted_forms
