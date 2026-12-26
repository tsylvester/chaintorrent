//! Unit tests for `RedirectCallDeps` Debug formatting, `RedirectCallParams` ordering, `RedirectContractCheck` ordering/diagnostics, and `test-support` builders/mocks in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use crate::declaration::{
    RedirectBackupPolicy, RedirectExecutionPayloadOverrides, RedirectIdentifier,
    RedirectInputOverrides, RedirectInvocationEnvelope, RedirectMemberDeclarationParamsOverrides,
    RedirectOperationKind, RedirectScope, RedirectScopeFormOverrides, RedirectScopedBinding,
    RedirectScopedBindingForm, RedirectStagePlanParamsOverrides, build_redirect_execution_payload,
    build_redirect_input, build_redirect_member_declaration, build_redirect_scope_form,
    build_redirect_stage_plan_params,
};

use super::interface::{RedirectCallDeps, RedirectCallFn, RedirectCallParams};
use super::interface_contract::{
    RedirectContractCheck, RedirectContractViolation, RedirectMemberFactory,
};
use super::mock::{
    RedirectCallDepsOverrides, RedirectCallParamsOverrides,
    RedirectContractRegressionCaseOverrides, RedirectContractRunnerDepsOverrides,
    RedirectContractRunnerParamsOverrides, RedirectContractRunnerPayloadOverrides,
    RedirectContractSuccessReturnOverrides, RedirectContractViolationOverrides,
    build_redirect_call_deps, build_redirect_call_params, build_redirect_contract_regression_case,
    build_redirect_contract_runner_deps, build_redirect_contract_runner_params,
    build_redirect_contract_runner_payload, build_redirect_contract_success_return,
    build_redirect_contract_violation, mock_call_redirect,
};
use super::test_harness::{TestPortBehavior, TestRedirectPort, poll_ready};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-07@v3, IC-06@v3, BRANCH-CALL-DEPS-DEBUG-AND-PARAMS-ORDER
/// Contract: RedirectCallDeps satisfies Send + Sync + 'static and formats secret-free Debug output from registered RedirectIdentifier::name spellings for both populated and empty maps, and RedirectCallParams orders lexicographically by (identifier, plan_params).
/// Arrange: populated and empty RedirectCallDeps alongside three distinct RedirectCallParams spanning operations and scopes.
/// Act: format both RedirectCallDeps via Debug and collect the RedirectCallParams into a BTreeSet.
/// Assert: RedirectCallDeps satisfies Send + Sync + 'static, populated Debug equals `RedirectCallDeps { members: ["npm"] }` without adapter internals, empty Debug equals `RedirectCallDeps { members: [] }`, and BTreeSet orders params lexicographically by (identifier, plan_params).
#[test]
fn redirect_call_deps_debug_and_params_ordering_are_deterministic() {
    // Arrange
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let port = TestRedirectPort::new_handle(declaration, TestPortBehavior::Conformant);
    let populated_deps =
        build_redirect_call_deps(port.clone(), RedirectCallDepsOverrides::default());
    let empty_deps = build_redirect_call_deps(
        port,
        RedirectCallDepsOverrides {
            members: Some(BTreeMap::new()),
        },
    );
    let apply_user = build_redirect_call_params(RedirectCallParamsOverrides {
        identifier: Some(RedirectIdentifier::Npm),
        plan_params: Some(build_redirect_stage_plan_params(
            RedirectStagePlanParamsOverrides {
                operation: Some(RedirectOperationKind::BackupAndApply),
                scope: Some(RedirectScope::User),
                ..Default::default()
            },
        )),
    });
    let apply_project = build_redirect_call_params(RedirectCallParamsOverrides {
        identifier: Some(RedirectIdentifier::Npm),
        plan_params: Some(build_redirect_stage_plan_params(
            RedirectStagePlanParamsOverrides {
                operation: Some(RedirectOperationKind::BackupAndApply),
                scope: Some(RedirectScope::Project),
                ..Default::default()
            },
        )),
    });
    let finalize_user = build_redirect_call_params(RedirectCallParamsOverrides {
        identifier: Some(RedirectIdentifier::Npm),
        plan_params: Some(build_redirect_stage_plan_params(
            RedirectStagePlanParamsOverrides {
                operation: Some(RedirectOperationKind::FinalizeRedirect),
                scope: Some(RedirectScope::User),
                ..Default::default()
            },
        )),
    });

    // Act
    let populated_debug = format!("{populated_deps:?}");
    let empty_debug = format!("{empty_deps:?}");
    let ordered: Vec<RedirectCallParams> =
        BTreeSet::from([finalize_user, apply_project, apply_user])
            .into_iter()
            .collect();

    // Assert
    assert_send_sync_static::<RedirectCallDeps>();
    assert_eq!(populated_debug, "RedirectCallDeps { members: [\"npm\"] }");
    assert_eq!(empty_debug, "RedirectCallDeps { members: [] }");
    assert_eq!(ordered, vec![apply_user, apply_project, finalize_user]);
} // redirect_call_deps_debug_and_params_ordering_are_deterministic

/// Covers: SI-07@v3, IC-06@v3, BRANCH-CONTRACT-CHECK-ORDER-AND-DIAGNOSTICS
/// Contract: RedirectContractCheck::ALL orders all 11 checks in ascending Ord and nonzero u8 tag order with distinct snake-case spellings, RedirectContractRunnerDeps formats a constant secret-free Debug summary, and RedirectContractViolation satisfies Send + Sync + 'static and formats Display with None Error::source.
/// Arrange: RedirectContractCheck::ALL, a RedirectContractRunnerDeps built with a member factory, and a RedirectContractViolation.
/// Act: inspect ALL order, tags, names, BTreeSet iteration, RedirectContractRunnerDeps Debug, and RedirectContractViolation Display/Error::source.
/// Assert: RedirectContractViolation satisfies Send + Sync + 'static, ALL matches BTreeSet iteration with tags 1_u8..=11_u8 and 11 distinct snake-case names, RunnerDeps Debug equals its constant summary, and Violation Display formats check name, member name, and detail with None source.
#[test]
fn contract_check_order_runner_deps_debug_and_violation_diagnostics_hold() {
    // Arrange
    let expected_names = [
        "accepted_form_computation",
        "forward_apply_emission",
        "provisional_compensate_emission",
        "finalizer_and_revert_emission",
        "resume_by_key_replay",
        "unaccepted_descriptor_refusal",
        "presence_nonce_exact_bounds",
        "presence_nonce_out_of_bounds_refusal",
        "cross_slot_and_scope_refusal",
        "malformed_product_value_refusal",
        "single_use_pre_effect_recovery",
    ];
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let factory: RedirectMemberFactory = Arc::new(move || {
        TestRedirectPort::new_handle(declaration.clone(), TestPortBehavior::Conformant)
    });
    let runner_deps = build_redirect_contract_runner_deps(
        factory,
        RedirectContractRunnerDepsOverrides::default(),
    );
    let violation = build_redirect_contract_violation(RedirectContractViolationOverrides {
        check: Some(RedirectContractCheck::SingleUsePreEffectRecovery),
        member: Some(RedirectIdentifier::Npm),
        detail: Some("missing recovered nonce".to_owned()),
    });

    // Act
    let all = RedirectContractCheck::ALL;
    let names: Vec<&'static str> = all.iter().map(|check| check.name()).collect();
    let tags: Vec<u8> = all.iter().map(|check| check.tag()).collect();
    let ordered: Vec<RedirectContractCheck> = all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let distinct_names: BTreeSet<&'static str> = names.iter().copied().collect();
    let runner_deps_debug = format!("{runner_deps:?}");
    let violation_display = violation.to_string();
    let violation_source_is_none = violation.source().is_none();

    // Assert
    assert_send_sync_static::<RedirectContractViolation>();
    assert_eq!(all.len(), 11);
    assert_eq!(ordered.as_slice(), &all);
    assert_eq!(names.as_slice(), &expected_names);
    assert_eq!(distinct_names.len(), 11);
    assert_eq!(tags, vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].tag() < pair[1].tag());
    }
    assert_eq!(
        runner_deps_debug,
        "RedirectContractRunnerDeps { build_member: \"RedirectMemberFactory\" }"
    );
    assert_eq!(
        violation_display,
        "redirect contract violation [check=single_use_pre_effect_recovery, member=npm]: missing recovered nonce"
    );
    assert!(violation_source_is_none);
} // contract_check_order_runner_deps_debug_and_violation_diagnostics_hold

/// Covers: SI-07@v3, IC-06@v3, BRANCH-CALL-FRESH-AND-RESUME-SUCCESS@v3
/// Contract: mock_call_redirect matches RedirectCallFn with zero extra parameters and returns operation-aligned RedirectOutput values across Fresh and ResumeByKey envelopes alongside contract-runner builders.
/// Arrange: default RedirectCallDeps, RedirectCallParams overridden to CustomRegistry and ForceRestoreFromSnapshotOnDrift, matching Fresh and ResumeByKey payloads, and contract-runner builder overrides.
/// Act: invoke mock_call_redirect through a RedirectCallFn function pointer across both envelopes and construct contract-runner params/payload/success values.
/// Assert: both mock calls return Ok with matching operation, member, scope, and backup_policy, and contract-runner builders apply overrides verbatim.
#[test]
fn mock_call_redirect_and_contract_builders_satisfy_signatures() -> Result<(), String> {
    // Arrange
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let port = TestRedirectPort::new_handle(declaration.clone(), TestPortBehavior::Conformant);
    let deps = build_redirect_call_deps(port, RedirectCallDepsOverrides::default());
    let params = build_redirect_call_params(RedirectCallParamsOverrides {
        plan_params: Some(build_redirect_stage_plan_params(
            RedirectStagePlanParamsOverrides {
                scope: Some(RedirectScope::CustomRegistry),
                backup_policy: Some(RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let fn_ptr: RedirectCallFn = mock_call_redirect;
    let fresh_payload = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        envelope: Some(RedirectInvocationEnvelope::Fresh(Box::new(
            build_redirect_input(RedirectInputOverrides {
                scope_form: Some(build_redirect_scope_form(RedirectScopeFormOverrides {
                    scoped_binding: Some(RedirectScopedBindingForm::CustomRegistryUser),
                    backup_policy: Some(RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift),
                    ..Default::default()
                })),
                scoped_binding: Some(RedirectScopedBinding::CustomRegistryUser),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });
    let resume_payload = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        envelope: Some(RedirectInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let fresh_output = poll_ready(fn_ptr(&deps, params, fresh_payload))?
        .map_err(|err| format!("mock fresh call failed: {err}"))?;
    let resume_output = poll_ready(fn_ptr(&deps, params, resume_payload))?
        .map_err(|err| format!("mock resume call failed: {err}"))?;
    let runner_params = build_redirect_contract_runner_params(
        &declaration,
        RedirectContractRunnerParamsOverrides {
            seed: Some([0x11_u8; 32]),
            sample_count: Some(2),
        },
    );
    let regression =
        build_redirect_contract_regression_case(RedirectContractRegressionCaseOverrides {
            check: Some(RedirectContractCheck::ResumeByKeyReplay),
            case_label: Some("custom_replay".to_owned()),
            seed: Some([0x22_u8; 32]),
        });
    let runner_payload =
        build_redirect_contract_runner_payload(RedirectContractRunnerPayloadOverrides {
            regression_cases: Some(vec![regression.clone()]),
        });
    let success_return =
        build_redirect_contract_success_return(RedirectContractSuccessReturnOverrides {
            cases_verified: Some(7),
        });

    // Assert
    assert_eq!(
        fresh_output.operation,
        RedirectOperationKind::BackupAndApply
    );
    assert_eq!(
        fresh_output.active_scope_form.member,
        RedirectIdentifier::Npm
    );
    assert_eq!(
        fresh_output.active_scope_form.scoped_binding.scope(),
        RedirectScope::CustomRegistry
    );
    assert_eq!(
        fresh_output.active_scope_form.backup_policy,
        RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift
    );
    assert_eq!(
        resume_output.operation,
        RedirectOperationKind::BackupAndApply
    );
    assert_eq!(
        resume_output.active_scope_form.member,
        RedirectIdentifier::Npm
    );
    assert_eq!(
        resume_output.active_scope_form.scoped_binding.scope(),
        RedirectScope::CustomRegistry
    );
    assert_eq!(
        resume_output.active_scope_form.backup_policy,
        RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift
    );
    assert_eq!(runner_params.seed, [0x11_u8; 32]);
    assert_eq!(runner_params.sample_count, 2);
    assert_eq!(runner_payload.regression_cases, vec![regression]);
    assert_eq!(success_return.cases_verified, 7);
    Ok(())
} // mock_call_redirect_and_contract_builders_satisfy_signatures
