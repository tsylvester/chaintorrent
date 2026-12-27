//! Unit tests for closed-set identifiers, `default_recovery_action`, HRESULT/local-detail validation, and error cause projections.

use std::collections::BTreeSet;

use firewall_port::declaration::{
    FirewallDeclarationError, FirewallOperationKind, FirewallRuleLabelConstructorParamsOverrides,
    build_firewall_rule_label,
};
use firewall_port::error::FirewallRecoveryAction;
use idempotency_store_port::error::{
    IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};

use super::interface::{
    WindowsFirewallComHresult, WindowsFirewallComHresultConstructorParams,
    WindowsFirewallComOperation, WindowsFirewallErrorCause, WindowsFirewallErrorCauseKind,
    WindowsFirewallErrorConstructionError, WindowsFirewallErrorDomain, WindowsFirewallFailureKind,
    WindowsFirewallLocalDetail, WindowsFirewallLocalDetailConstructorParams,
};
use super::mock::{
    WindowsFirewallLocalDetailConstructorParamsOverrides, build_windows_firewall_local_detail,
};

const UNKNOWN_TOKEN: &str = "__unknown_windows_firewall_token__";
const UNKNOWN_WIRE_CODE: u8 = 250_u8;

struct ClosedSetSpec<'a, T> {
    all: &'a [T],
    expected_codes: &'a [u8],
    expected_names: &'a [&'static str],
    domain: WindowsFirewallErrorDomain,
    wire_code_fn: fn(T) -> u8,
    name_fn: fn(T) -> &'static str,
    from_code_fn: fn(u8) -> Result<T, WindowsFirewallErrorConstructionError>,
    from_name_fn: fn(&str) -> Result<T, WindowsFirewallErrorConstructionError>,
}

fn check_closed_set<T>(spec: ClosedSetSpec<'_, T>) -> Vec<String>
where
    T: Copy
        + Ord
        + std::fmt::Debug
        + TryFrom<u8, Error = WindowsFirewallErrorConstructionError>
        + TryFrom<&'static str, Error = WindowsFirewallErrorConstructionError>,
{
    let ClosedSetSpec {
        all,
        expected_codes,
        expected_names,
        domain,
        wire_code_fn,
        name_fn,
        from_code_fn,
        from_name_fn,
    } = spec;
    let mut failures = Vec::new();
    let sorted: Vec<T> = all
        .iter()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    if sorted.as_slice() != all {
        failures.push(format!("{}: BTreeSet order mismatch", domain.name()));
    }
    let actual_codes: Vec<u8> = all.iter().copied().map(wire_code_fn).collect();
    if actual_codes.as_slice() != expected_codes {
        failures.push(format!(
            "{}: codes {actual_codes:?} != {expected_codes:?}",
            domain.name()
        ));
    }
    let actual_names: Vec<&str> = all.iter().copied().map(name_fn).collect();
    if actual_names.as_slice() != expected_names {
        failures.push(format!(
            "{}: names {actual_names:?} != {expected_names:?}",
            domain.name()
        ));
    }
    for ((&variant, &code), &spelling) in all
        .iter()
        .zip(expected_codes.iter())
        .zip(expected_names.iter())
    {
        if from_code_fn(code) != Ok(variant) || T::try_from(code) != Ok(variant) {
            failures.push(format!(
                "{}: wire_code {code} round-trip failed",
                domain.name()
            ));
        }
        if from_name_fn(spelling) != Ok(variant) || T::try_from(spelling) != Ok(variant) {
            failures.push(format!(
                "{}: name {spelling:?} round-trip failed",
                domain.name()
            ));
        }
    }
    for bad_code in [0_u8, UNKNOWN_WIRE_CODE] {
        let expected = Err(WindowsFirewallErrorConstructionError::UnknownWireCode {
            domain,
            unrecognized_code: bad_code,
        });
        if from_code_fn(bad_code) != expected || T::try_from(bad_code) != expected {
            failures.push(format!(
                "{}: bad wire_code {bad_code} not refused",
                domain.name()
            ));
        }
    }
    let expected_name_err = Err(WindowsFirewallErrorConstructionError::UnknownName {
        domain,
        unrecognized_name: UNKNOWN_TOKEN.to_owned(),
    });
    if from_name_fn(UNKNOWN_TOKEN) != expected_name_err
        || T::try_from(UNKNOWN_TOKEN) != expected_name_err
    {
        failures.push(format!("{}: bad name not refused", domain.name()));
    }
    failures
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-CLOSED-SET-ORDER-AND-WIRE-CODE, BRANCH-CLOSED-SET-ADMIT-KNOWN-WIRE-CODE, BRANCH-CLOSED-SET-REFUSE-UNKNOWN-WIRE-CODE, BRANCH-CLOSED-SET-ADMIT-KNOWN-NAME, BRANCH-CLOSED-SET-REFUSE-UNKNOWN-NAME
/// Contract: all four closed-set identifiers declare ALL in strictly ascending Ord and nonzero wire_code order, round-trip known wire codes and names via try_from_* and TryFrom, and refuse 0_u8, unknown wire codes, and unknown names with their typed WindowsFirewallErrorDomain.
/// Arrange: ALL slices, expected wire codes, and canonical snake-case names for Domain, ComOperation, FailureKind, and CauseKind.
/// Act: verify Ord/BTreeSet ordering, wire_code, name, known admissions, and unknown refusals across all four closed sets.
/// Assert: zero verification failures are collected.
#[test]
fn closed_set_identifiers_obey_order_wire_code_name_and_admission_contracts() {
    // Arrange
    let mut failures = Vec::new();

    // Act
    failures.extend(check_closed_set(ClosedSetSpec {
        all: &WindowsFirewallErrorDomain::ALL,
        expected_codes: &[1_u8, 2_u8, 3_u8, 4_u8],
        expected_names: &["domain", "failure_kind", "com_operation", "cause_kind"],
        domain: WindowsFirewallErrorDomain::Domain,
        wire_code_fn: WindowsFirewallErrorDomain::wire_code,
        name_fn: WindowsFirewallErrorDomain::name,
        from_code_fn: WindowsFirewallErrorDomain::try_from_wire_code,
        from_name_fn: WindowsFirewallErrorDomain::try_from_name,
    }));
    failures.extend(check_closed_set(ClosedSetSpec {
        all: &WindowsFirewallComOperation::ALL,
        expected_codes: &[1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8],
        expected_names: &[
            "initialize_policy2",
            "enumerate_rules",
            "add_rule",
            "remove_rule",
            "query_rule",
            "verify_profile_state",
        ],
        domain: WindowsFirewallErrorDomain::ComOperation,
        wire_code_fn: WindowsFirewallComOperation::wire_code,
        name_fn: WindowsFirewallComOperation::name,
        from_code_fn: WindowsFirewallComOperation::try_from_wire_code,
        from_name_fn: WindowsFirewallComOperation::try_from_name,
    }));
    failures.extend(check_closed_set(ClosedSetSpec {
        all: &WindowsFirewallFailureKind::ALL,
        expected_codes: &[1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8, 7_u8, 8_u8],
        expected_names: &[
            "consent_denied_by_operator",
            "elevation_required",
            "profile_policy_disabled",
            "rule_envelope_violation",
            "com_service_unavailable",
            "call_deadline_elapsed",
            "rule_state_drift_observed",
            "com_api_fault",
        ],
        domain: WindowsFirewallErrorDomain::FailureKind,
        wire_code_fn: WindowsFirewallFailureKind::wire_code,
        name_fn: WindowsFirewallFailureKind::name,
        from_code_fn: WindowsFirewallFailureKind::try_from_wire_code,
        from_name_fn: WindowsFirewallFailureKind::try_from_name,
    }));
    failures.extend(check_closed_set(ClosedSetSpec {
        all: &WindowsFirewallErrorCauseKind::ALL,
        expected_codes: &[1_u8, 2_u8, 3_u8],
        expected_names: &["local_failure", "firewall_declaration", "idempotency_store"],
        domain: WindowsFirewallErrorDomain::CauseKind,
        wire_code_fn: WindowsFirewallErrorCauseKind::wire_code,
        name_fn: WindowsFirewallErrorCauseKind::name,
        from_code_fn: WindowsFirewallErrorCauseKind::try_from_wire_code,
        from_name_fn: WindowsFirewallErrorCauseKind::try_from_name,
    }));

    // Assert
    assert!(failures.is_empty(), "closed-set failures: {failures:?}");
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-FAILURE-KIND-DEFAULT-RECOVERY-ACTION
/// Contract: WindowsFirewallFailureKind::default_recovery_action maps every variant to its exact consent-preserving FirewallRecoveryAction.
/// Arrange: expected (WindowsFirewallFailureKind, FirewallRecoveryAction) mapping covering all 8 variants.
/// Act: evaluate default_recovery_action() across WindowsFirewallFailureKind::ALL.
/// Assert: every variant matches its expected consent-preserving FirewallRecoveryAction.
#[test]
fn failure_kind_default_recovery_action_maps_all_variants() {
    // Arrange
    let expected = [
        (
            WindowsFirewallFailureKind::ConsentDeniedByOperator,
            FirewallRecoveryAction::ReverifyConsentedRuleInput,
        ),
        (
            WindowsFirewallFailureKind::ElevationRequired,
            FirewallRecoveryAction::ReverifyConsentedRuleInput,
        ),
        (
            WindowsFirewallFailureKind::ProfilePolicyDisabled,
            FirewallRecoveryAction::ReverifyConsentedRuleInput,
        ),
        (
            WindowsFirewallFailureKind::RuleEnvelopeViolation,
            FirewallRecoveryAction::ReverifyConsentedRuleInput,
        ),
        (
            WindowsFirewallFailureKind::ComServiceUnavailable,
            FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs,
        ),
        (
            WindowsFirewallFailureKind::CallDeadlineElapsed,
            FirewallRecoveryAction::AwaitActiveLeaseOrReconcile,
        ),
        (
            WindowsFirewallFailureKind::RuleStateDriftObserved,
            FirewallRecoveryAction::InspectSettledOutcomeOrCompensate,
        ),
        (
            WindowsFirewallFailureKind::ComApiFault,
            FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs,
        ),
    ];

    // Act
    let actual: Vec<(WindowsFirewallFailureKind, FirewallRecoveryAction)> =
        WindowsFirewallFailureKind::ALL
            .into_iter()
            .map(|kind| (kind, kind.default_recovery_action()))
            .collect();

    // Assert
    assert_eq!(actual.as_slice(), &expected);
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-HRESULT-NON-FAILURE-REFUSED, BRANCH-HRESULT-VALID, BRANCH-LOCAL-DETAIL-COM-FAULT-MISSING-FIELDS, BRANCH-LOCAL-DETAIL-VALID
/// Contract: WindowsFirewallComHresult refuses raw_code >= 0 and admits negative FAILED(hr) codes; WindowsFirewallLocalDetail refuses ComApiFault missing com_operation or hresult and admits complete ComApiFault and non-ComApiFault details.
/// Arrange: S_OK (0), S_FALSE (1), E_ACCESSDENIED (-2147024891), a validated FirewallRuleLabel, and local detail constructor params.
/// Act: invoke try_new on WindowsFirewallComHresult and WindowsFirewallLocalDetail across valid and invalid inputs.
/// Assert: non-negative HRESULTs return NonFailureHresult, negative HRESULT admits raw_code, incomplete ComApiFault returns ComApiFaultRequiresOperationAndHresult, and valid details expose exact getters.
#[test]
fn hresult_and_local_detail_enforce_boundary_invariants() {
    // Arrange
    let label = build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides::default());
    let valid_raw = -2_147_024_891_i32;

    // Act
    let s_ok = WindowsFirewallComHresult::try_new(WindowsFirewallComHresultConstructorParams {
        raw_code: 0_i32,
    });
    let s_false = WindowsFirewallComHresult::try_new(WindowsFirewallComHresultConstructorParams {
        raw_code: 1_i32,
    });
    let admitted_hr =
        WindowsFirewallComHresult::try_new(WindowsFirewallComHresultConstructorParams {
            raw_code: valid_raw,
        })
        .expect("negative HRESULT must be admitted");
    let missing_op =
        WindowsFirewallLocalDetail::try_new(WindowsFirewallLocalDetailConstructorParams {
            failure_kind: WindowsFirewallFailureKind::ComApiFault,
            operation: FirewallOperationKind::ApplyRule,
            com_operation: None,
            hresult: Some(admitted_hr),
            rule_label: None,
        });
    let missing_hr =
        WindowsFirewallLocalDetail::try_new(WindowsFirewallLocalDetailConstructorParams {
            failure_kind: WindowsFirewallFailureKind::ComApiFault,
            operation: FirewallOperationKind::ApplyRule,
            com_operation: Some(WindowsFirewallComOperation::AddRule),
            hresult: None,
            rule_label: None,
        });
    let valid_com =
        WindowsFirewallLocalDetail::try_new(WindowsFirewallLocalDetailConstructorParams {
            failure_kind: WindowsFirewallFailureKind::ComApiFault,
            operation: FirewallOperationKind::ApplyRule,
            com_operation: Some(WindowsFirewallComOperation::AddRule),
            hresult: Some(admitted_hr),
            rule_label: Some(label.clone()),
        })
        .expect("complete ComApiFault detail must succeed");
    let valid_consent =
        WindowsFirewallLocalDetail::try_new(WindowsFirewallLocalDetailConstructorParams {
            failure_kind: WindowsFirewallFailureKind::ConsentDeniedByOperator,
            operation: FirewallOperationKind::ApplyRule,
            com_operation: None,
            hresult: None,
            rule_label: None,
        })
        .expect("non-ComApiFault detail without COM fields must succeed");

    // Assert
    assert_eq!(
        s_ok,
        Err(WindowsFirewallErrorConstructionError::NonFailureHresult { raw_code: 0_i32 })
    );
    assert_eq!(
        s_false,
        Err(WindowsFirewallErrorConstructionError::NonFailureHresult { raw_code: 1_i32 })
    );
    assert_eq!(admitted_hr.raw_code(), valid_raw);
    assert_eq!(
        missing_op,
        Err(WindowsFirewallErrorConstructionError::ComApiFaultRequiresOperationAndHresult)
    );
    assert_eq!(
        missing_hr,
        Err(WindowsFirewallErrorConstructionError::ComApiFaultRequiresOperationAndHresult)
    );
    assert_eq!(
        valid_com.failure_kind(),
        WindowsFirewallFailureKind::ComApiFault
    );
    assert_eq!(valid_com.operation(), FirewallOperationKind::ApplyRule);
    assert_eq!(
        valid_com.com_operation(),
        Some(WindowsFirewallComOperation::AddRule)
    );
    assert_eq!(valid_com.hresult(), Some(admitted_hr));
    assert_eq!(valid_com.rule_label(), Some(&label));
    assert_eq!(
        valid_consent.failure_kind(),
        WindowsFirewallFailureKind::ConsentDeniedByOperator
    );
    assert_eq!(valid_consent.com_operation(), None);
    assert_eq!(valid_consent.hresult(), None);
    assert_eq!(valid_consent.rule_label(), None);
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-CAUSE-PROJECTIONS
/// Contract: WindowsFirewallErrorCause projects exact WindowsFirewallErrorCauseKind and borrows Some on the active arm and None on the other two arms.
/// Arrange: LocalFailure, FirewallDeclaration, and IdempotencyStore cause variants.
/// Act: inspect kind(), local_detail(), firewall_declaration_error(), and idempotency_store_error() on all three causes.
/// Assert: each cause returns its matching kind and Some reference while returning None for the other two projections.
#[test]
fn cause_projections_match_active_arm_exclusively() {
    // Arrange
    let detail = build_windows_firewall_local_detail(
        WindowsFirewallLocalDetailConstructorParamsOverrides::default(),
    );
    let decl_err = FirewallDeclarationError::DisabledConsentPolicyForbidsMutation {
        operation: FirewallOperationKind::ApplyRule,
    };
    let store_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides::default());

    let local_cause = WindowsFirewallErrorCause::LocalFailure(detail.clone());
    let decl_cause = WindowsFirewallErrorCause::FirewallDeclaration(decl_err.clone());
    let store_cause = WindowsFirewallErrorCause::IdempotencyStore(Box::new(store_err));

    // Act
    let local_kind = local_cause.kind();
    let local_detail_ref = local_cause.local_detail();
    let local_decl_ref = local_cause.firewall_declaration_error();
    let local_store_is_none = local_cause.idempotency_store_error().is_none();

    let decl_kind = decl_cause.kind();
    let decl_detail_ref = decl_cause.local_detail();
    let decl_decl_ref = decl_cause.firewall_declaration_error();
    let decl_store_is_none = decl_cause.idempotency_store_error().is_none();

    let store_kind = store_cause.kind();
    let store_detail_ref = store_cause.local_detail();
    let store_decl_ref = store_cause.firewall_declaration_error();
    let store_err_is_some = store_cause.idempotency_store_error().is_some();

    // Assert
    assert_eq!(local_kind, WindowsFirewallErrorCauseKind::LocalFailure);
    assert_eq!(local_detail_ref, Some(&detail));
    assert_eq!(local_decl_ref, None);
    assert!(local_store_is_none);

    assert_eq!(
        decl_kind,
        WindowsFirewallErrorCauseKind::FirewallDeclaration
    );
    assert_eq!(decl_detail_ref, None);
    assert_eq!(decl_decl_ref, Some(&decl_err));
    assert!(decl_store_is_none);

    assert_eq!(store_kind, WindowsFirewallErrorCauseKind::IdempotencyStore);
    assert_eq!(store_detail_ref, None);
    assert_eq!(store_decl_ref, None);
    assert!(store_err_is_some);
}
