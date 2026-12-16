//! Unit tests for closed-set `Ord` ordering, all 17 closed identifier/form-descriptor boundary admissions, incident scope admission, protocol-profile projections, and durable-job-state incident partitioning.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use super::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationCompatibilityStatus, EscalationCrashRepetition, EscalationInheritedProperty,
    EscalationOutputFieldInheritance, EscalationProtocolProfile, EscalationRecordDisposition,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationConformanceCheck,
    OperatorEscalationDeclarationError, OperatorEscalationDomain,
    OperatorEscalationEncodingVersion, OperatorEscalationFinalityMode,
    OperatorEscalationIdentifier, OperatorEscalationIncidentKind, OperatorEscalationInputSlot,
    OperatorEscalationMemberDeclarationParamsOverrides, OperatorEscalationPlanParamsOverrides,
    OperatorEscalationReceiptFormDescriptor, OperatorRecoveryAction,
    build_operator_escalation_member_declaration, build_operator_escalation_plan_params,
};

fn assert_strictly_ascending_all<T: Copy + Ord + std::fmt::Debug>(
    label: &str,
    all: &[T],
    wire_code_fn: fn(T) -> u8,
) {
    assert!(!all.is_empty(), "{label} ALL slice must be non-empty");
    for window in all.windows(2) {
        let left = window[0];
        let right = window[1];
        assert!(
            left < right,
            "{label} ALL must ascend strictly under Ord: {left:?} < {right:?}"
        );
        assert!(
            wire_code_fn(left) < wire_code_fn(right),
            "{label} wire_code must ascend strictly over ALL"
        );
    }
    assert!(
        wire_code_fn(all[0]) >= 1_u8,
        "{label} must reserve 0_u8 and start wire codes at >= 1"
    );
    let reversed: Vec<T> = all.iter().copied().rev().collect();
    let ordered_set: BTreeSet<T> = reversed.into_iter().collect();
    let collected: Vec<T> = ordered_set.into_iter().collect();
    assert_eq!(
        collected.as_slice(),
        all,
        "{label} BTreeSet iteration must match ALL"
    );
}

/// Covers: XA-04, RO-05, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed-set enum, conformance check enum, inheritance binding, plan-parameter struct, and member declaration in declaration orders strictly in canonical ALL and field declaration order under Ord and BTreeSet.
/// Arrange: ALL arrays across all 17 closed identifier and form-descriptor enums plus OperatorEscalationConformanceCheck, paired EscalationOutputFieldInheritance bindings, OperatorEscalationPlanParams variants, and OperatorEscalationMemberDeclaration instances.
/// Act: compare adjacent ALL pairs and field-varying struct pairs under Ord and collect reversed slices into BTreeSet.
/// Assert: every ALL slice and wire_code sequence is strictly ascending, BTreeSet reproduces ALL, and EscalationOutputFieldInheritance, OperatorEscalationPlanParams, and OperatorEscalationMemberDeclaration order deterministically by their declared fields.
#[test]
fn closed_sets_and_declarations_order_strictly_ascending_under_ord_and_btree_set() {
    // Arrange
    let first_plan = build_operator_escalation_plan_params(OperatorEscalationPlanParamsOverrides {
        expected_incident_kind: Some(OperatorEscalationIncidentKind::UnresolvableLease),
        expected_protocol_profile: Some(EscalationProtocolProfile::HostOnly),
    });
    let second_plan =
        build_operator_escalation_plan_params(OperatorEscalationPlanParamsOverrides {
            expected_incident_kind: Some(OperatorEscalationIncidentKind::UnresolvableLease),
            expected_protocol_profile: Some(EscalationProtocolProfile::BaseEvm),
        });
    let third_plan = build_operator_escalation_plan_params(OperatorEscalationPlanParamsOverrides {
        expected_incident_kind: Some(OperatorEscalationIncidentKind::CompensationFailure),
        expected_protocol_profile: Some(EscalationProtocolProfile::HostOnly),
    });
    let single_form_decl = build_operator_escalation_member_declaration(
        OperatorEscalationMemberDeclarationParamsOverrides {
            accepted_incident_alert_forms: Some(BTreeSet::from([
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            ])),
            ..OperatorEscalationMemberDeclarationParamsOverrides::default()
        },
    );
    let full_decl = build_operator_escalation_member_declaration(
        OperatorEscalationMemberDeclarationParamsOverrides::default(),
    );

    // Act
    let bindings = OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded
        .inherited_field_bindings();
    let plan_set: BTreeSet<_> = [third_plan, first_plan, second_plan].into_iter().collect();
    let decl_set: BTreeSet<_> = [full_decl.clone(), single_form_decl.clone()]
        .into_iter()
        .collect();

    // Assert
    assert_strictly_ascending_all(
        "OperatorEscalationDomain",
        &OperatorEscalationDomain::ALL,
        OperatorEscalationDomain::wire_code,
    );
    assert_strictly_ascending_all(
        "OperatorEscalationEncodingVersion",
        &OperatorEscalationEncodingVersion::ALL,
        OperatorEscalationEncodingVersion::wire_code,
    );
    assert_strictly_ascending_all(
        "OperatorEscalationIdentifier",
        &OperatorEscalationIdentifier::ALL,
        OperatorEscalationIdentifier::wire_code,
    );
    assert_strictly_ascending_all(
        "OperatorEscalationInputSlot",
        &OperatorEscalationInputSlot::ALL,
        OperatorEscalationInputSlot::wire_code,
    );
    assert_strictly_ascending_all(
        "OperatorEscalationFinalityMode",
        &OperatorEscalationFinalityMode::ALL,
        OperatorEscalationFinalityMode::wire_code,
    );
    assert_strictly_ascending_all(
        "EscalationCrashRepetition",
        &EscalationCrashRepetition::ALL,
        EscalationCrashRepetition::wire_code,
    );
    assert_strictly_ascending_all(
        "OperatorEscalationIncidentKind",
        &OperatorEscalationIncidentKind::ALL,
        OperatorEscalationIncidentKind::wire_code,
    );
    assert_strictly_ascending_all(
        "EscalationProtocolProfile",
        &EscalationProtocolProfile::ALL,
        EscalationProtocolProfile::wire_code,
    );
    assert_strictly_ascending_all(
        "EscalationInheritedProperty",
        &EscalationInheritedProperty::ALL,
        EscalationInheritedProperty::wire_code,
    );
    assert_strictly_ascending_all(
        "EscalatedCapabilityKind",
        &EscalatedCapabilityKind::ALL,
        EscalatedCapabilityKind::wire_code,
    );
    assert_strictly_ascending_all(
        "DegradedDependencyKind",
        &DegradedDependencyKind::ALL,
        DegradedDependencyKind::wire_code,
    );
    assert_strictly_ascending_all(
        "EscalationCompatibilityStatus",
        &EscalationCompatibilityStatus::ALL,
        EscalationCompatibilityStatus::wire_code,
    );
    assert_strictly_ascending_all(
        "EscalatedDurableJobState",
        &EscalatedDurableJobState::ALL,
        EscalatedDurableJobState::wire_code,
    );
    assert_strictly_ascending_all(
        "OperatorRecoveryAction",
        &OperatorRecoveryAction::ALL,
        OperatorRecoveryAction::wire_code,
    );
    assert_strictly_ascending_all(
        "EscalationRecordDisposition",
        &EscalationRecordDisposition::ALL,
        EscalationRecordDisposition::wire_code,
    );
    assert_strictly_ascending_all(
        "OperatorEscalationAlertFormDescriptor",
        &OperatorEscalationAlertFormDescriptor::ALL,
        OperatorEscalationAlertFormDescriptor::wire_code,
    );
    assert_strictly_ascending_all(
        "OperatorEscalationReceiptFormDescriptor",
        &OperatorEscalationReceiptFormDescriptor::ALL,
        OperatorEscalationReceiptFormDescriptor::wire_code,
    );
    assert_strictly_ascending_all(
        "OperatorEscalationConformanceCheck",
        &OperatorEscalationConformanceCheck::ALL,
        OperatorEscalationConformanceCheck::wire_code,
    );
    assert_eq!(bindings.len(), 2);
    assert!(bindings[0] < bindings[1]);
    let ordered_bindings: BTreeSet<EscalationOutputFieldInheritance> =
        bindings.iter().copied().rev().collect();
    assert_eq!(
        ordered_bindings.into_iter().collect::<Vec<_>>(),
        bindings.to_vec()
    );
    assert_eq!(
        plan_set.into_iter().collect::<Vec<_>>(),
        vec![first_plan, second_plan, third_plan]
    );
    assert!(single_form_decl < full_decl);
    assert_eq!(
        decl_set.into_iter().collect::<Vec<_>>(),
        vec![single_form_decl, full_decl]
    );
} // closed_sets_and_declarations_order_strictly_ascending_under_ord_and_btree_set

macro_rules! assert_closed_enum_round_trip_and_refusals {
    ($ty:ty, $domain:expr, $max_code:expr) => {{
        let mut seen_names = BTreeSet::new();
        let mut seen_codes = BTreeSet::new();
        for variant in <$ty>::ALL {
            let spelling = variant.name();
            let code = variant.wire_code();
            assert!(!spelling.is_empty());
            assert!(seen_names.insert(spelling));
            assert!(seen_codes.insert(code));
            assert_eq!(<$ty>::try_from_name(spelling), Ok(variant));
            assert_eq!(<$ty>::try_from(spelling), Ok(variant));
            assert_eq!(<$ty>::try_from_wire_code(code), Ok(variant));
            assert_eq!(<$ty>::try_from(code), Ok(variant));
        }
        let expected_name_err = Err(OperatorEscalationDeclarationError::UnknownIdentifierName {
            domain: $domain,
            unrecognized_name: "unrecognized_variant".to_owned(),
        });
        assert_eq!(
            <$ty>::try_from_name("unrecognized_variant"),
            expected_name_err
        );
        assert_eq!(<$ty>::try_from("unrecognized_variant"), expected_name_err);
        assert_eq!(
            <$ty>::try_from_wire_code(0_u8),
            Err(OperatorEscalationDeclarationError::UnknownWireCode {
                domain: $domain,
                wire_code: 0_u8,
            })
        );
        assert_eq!(
            <$ty>::try_from($max_code + 1_u8),
            Err(OperatorEscalationDeclarationError::UnknownWireCode {
                domain: $domain,
                wire_code: $max_code + 1_u8,
            })
        );
    }};
}

/// Covers: XA-04, RO-05, BRANCH-CLOSED-ENUM-NAME-SPELLING, BRANCH-CLOSED-ENUM-WIRE-CODE, BRANCH-CLOSED-ENUM-TRY-FROM-NAME-ADMITTED, BRANCH-CLOSED-ENUM-TRY-FROM-NAME-REFUSED, BRANCH-CLOSED-ENUM-TRY-FROM-WIRE-CODE-ADMITTED, BRANCH-CLOSED-ENUM-TRY-FROM-WIRE-CODE-REFUSED
/// Contract: all 17 closed identifier and form-descriptor enums map every variant to a distinct lowercase snake-case spelling and nonzero wire code, round-trip via try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, and refuse unknown spellings and zero/out-of-range wire codes under their exact OperatorEscalationDomain.
/// Arrange: ALL slices and domain tags across all 17 closed enums plus forbidden bypass recovery action spellings.
/// Act: round-trip every variant's name() and wire_code() and submit unrecognized spellings, 0_u8, and max_code + 1_u8 to each enum.
/// Assert: every variant round-trips cleanly, unrecognized names and invalid wire codes fail with UnknownIdentifierName and UnknownWireCode for the owning domain, and OperatorRecoveryAction refuses bypass action names.
#[test]
fn closed_enums_round_trip_spellings_and_wire_codes_and_refuse_unknown_inputs() {
    // Arrange
    let forbidden_bypass_actions = [
        "skip_signature_verification",
        "skip_quorum_check",
        "allow_zero_rtt_replay",
        "discard_custody_lock",
        "replace_principal_silently",
    ];

    // Act
    let mut bypass_outcomes = Vec::with_capacity(forbidden_bypass_actions.len());
    for bypass in forbidden_bypass_actions {
        bypass_outcomes.push((bypass, OperatorRecoveryAction::try_from_name(bypass)));
    }

    // Assert
    assert_closed_enum_round_trip_and_refusals!(
        OperatorEscalationDomain,
        OperatorEscalationDomain::Domain,
        17_u8
    );
    assert_closed_enum_round_trip_and_refusals!(
        OperatorEscalationEncodingVersion,
        OperatorEscalationDomain::EncodingVersion,
        1_u8
    );
    assert_closed_enum_round_trip_and_refusals!(
        OperatorEscalationIdentifier,
        OperatorEscalationDomain::MemberIdentifier,
        1_u8
    );
    assert_closed_enum_round_trip_and_refusals!(
        OperatorEscalationInputSlot,
        OperatorEscalationDomain::InputSlot,
        1_u8
    );
    assert_closed_enum_round_trip_and_refusals!(
        OperatorEscalationFinalityMode,
        OperatorEscalationDomain::FinalityMode,
        3_u8
    );
    assert_closed_enum_round_trip_and_refusals!(
        EscalationCrashRepetition,
        OperatorEscalationDomain::CrashRepetition,
        2_u8
    );
    assert_closed_enum_round_trip_and_refusals!(
        OperatorEscalationIncidentKind,
        OperatorEscalationDomain::IncidentKind,
        2_u8
    );
    assert_closed_enum_round_trip_and_refusals!(
        EscalationProtocolProfile,
        OperatorEscalationDomain::ProtocolProfile,
        3_u8
    );
    assert_closed_enum_round_trip_and_refusals!(
        EscalationInheritedProperty,
        OperatorEscalationDomain::InheritedProperty,
        2_u8
    );
    assert_closed_enum_round_trip_and_refusals!(
        EscalatedCapabilityKind,
        OperatorEscalationDomain::EscalatedCapability,
        18_u8
    );
    assert_closed_enum_round_trip_and_refusals!(
        DegradedDependencyKind,
        OperatorEscalationDomain::DegradedDependency,
        11_u8
    );
    assert_closed_enum_round_trip_and_refusals!(
        EscalationCompatibilityStatus,
        OperatorEscalationDomain::CompatibilityStatus,
        4_u8
    );
    assert_closed_enum_round_trip_and_refusals!(
        EscalatedDurableJobState,
        OperatorEscalationDomain::DurableJobState,
        5_u8
    );
    assert_closed_enum_round_trip_and_refusals!(
        OperatorRecoveryAction,
        OperatorEscalationDomain::RecoveryAction,
        7_u8
    );
    assert_closed_enum_round_trip_and_refusals!(
        EscalationRecordDisposition,
        OperatorEscalationDomain::RecordDisposition,
        2_u8
    );
    assert_closed_enum_round_trip_and_refusals!(
        OperatorEscalationAlertFormDescriptor,
        OperatorEscalationDomain::AlertForm,
        6_u8
    );
    assert_closed_enum_round_trip_and_refusals!(
        OperatorEscalationReceiptFormDescriptor,
        OperatorEscalationDomain::ReceiptForm,
        6_u8
    );

    for (bypass, outcome) in bypass_outcomes {
        assert_eq!(
            outcome,
            Err(OperatorEscalationDeclarationError::UnknownIdentifierName {
                domain: OperatorEscalationDomain::RecoveryAction,
                unrecognized_name: bypass.to_owned(),
            })
        );
    }
} // closed_enums_round_trip_spellings_and_wire_codes_and_refuse_unknown_inputs

/// Covers: XA-04, RO-05, BRANCH-INCIDENT-SCOPE-UNRESOLVABLE-LEASE-ADMITTED, BRANCH-INCIDENT-SCOPE-UNRESOLVABLE-LEASE-REFUSED, BRANCH-INCIDENT-SCOPE-COMPENSATION-FAILURE-ADMITTED, BRANCH-INCIDENT-SCOPE-COMPENSATION-FAILURE-REFUSED, BRANCH-PROFILE-HOST-ONLY-NO-CHAIN-ANCHORS, BRANCH-PROFILE-BASE-EVM-CHAIN-ANCHORS, BRANCH-PROFILE-CHAIN-PQ-CHAIN-ANCHORS, BRANCH-JOB-STATE-ADMITTED-FOR-UNRESOLVABLE-LEASE, BRANCH-JOB-STATE-ADMITTED-FOR-COMPENSATION-FAILURE, BRANCH-JOB-STATE-REFUSED-CROSS-INCIDENT
/// Contract: OperatorEscalationIncidentKind::admits_idempotency_scope, EscalationProtocolProfile anchor projectors, and EscalatedDurableJobState::is_admitted_for_incident enforce exact closed compatibility matrices across every variant pair.
/// Arrange: complete scope matrix for both incident kinds, all three protocol profiles, and all five durable job states across both incident kinds.
/// Act: evaluate admits_idempotency_scope, expected_caip2_namespace, expected_principal_form, expected_entitlement_form, and is_admitted_for_incident on every combination.
/// Assert: every combination matches its exact declared boolean or Option descriptor projection.
#[test]
fn incident_kind_protocol_profile_and_durable_job_state_enforce_closed_policy_matrices() {
    // Arrange
    let scope_cases = [
        (
            OperatorEscalationIncidentKind::UnresolvableLease,
            IdempotencyScopeKind::SagaRun,
            true,
        ),
        (
            OperatorEscalationIncidentKind::UnresolvableLease,
            IdempotencyScopeKind::StageExecution,
            true,
        ),
        (
            OperatorEscalationIncidentKind::UnresolvableLease,
            IdempotencyScopeKind::InnerFamilyCall,
            true,
        ),
        (
            OperatorEscalationIncidentKind::UnresolvableLease,
            IdempotencyScopeKind::SagaFinalizer,
            true,
        ),
        (
            OperatorEscalationIncidentKind::UnresolvableLease,
            IdempotencyScopeKind::SagaCompensation,
            false,
        ),
        (
            OperatorEscalationIncidentKind::CompensationFailure,
            IdempotencyScopeKind::SagaCompensation,
            true,
        ),
        (
            OperatorEscalationIncidentKind::CompensationFailure,
            IdempotencyScopeKind::SagaRun,
            true,
        ),
        (
            OperatorEscalationIncidentKind::CompensationFailure,
            IdempotencyScopeKind::StageExecution,
            false,
        ),
        (
            OperatorEscalationIncidentKind::CompensationFailure,
            IdempotencyScopeKind::InnerFamilyCall,
            false,
        ),
        (
            OperatorEscalationIncidentKind::CompensationFailure,
            IdempotencyScopeKind::SagaFinalizer,
            false,
        ),
    ];
    let job_state_cases = [
        (
            EscalatedDurableJobState::LapsedInFlightUnresolvable,
            OperatorEscalationIncidentKind::UnresolvableLease,
            true,
        ),
        (
            EscalatedDurableJobState::SupersededTokenObserved,
            OperatorEscalationIncidentKind::UnresolvableLease,
            true,
        ),
        (
            EscalatedDurableJobState::CustodyFingerprintDiverged,
            OperatorEscalationIncidentKind::UnresolvableLease,
            true,
        ),
        (
            EscalatedDurableJobState::FinalizerBlocked,
            OperatorEscalationIncidentKind::UnresolvableLease,
            true,
        ),
        (
            EscalatedDurableJobState::CompensationHalted,
            OperatorEscalationIncidentKind::UnresolvableLease,
            false,
        ),
        (
            EscalatedDurableJobState::CompensationHalted,
            OperatorEscalationIncidentKind::CompensationFailure,
            true,
        ),
        (
            EscalatedDurableJobState::LapsedInFlightUnresolvable,
            OperatorEscalationIncidentKind::CompensationFailure,
            false,
        ),
        (
            EscalatedDurableJobState::SupersededTokenObserved,
            OperatorEscalationIncidentKind::CompensationFailure,
            false,
        ),
        (
            EscalatedDurableJobState::CustodyFingerprintDiverged,
            OperatorEscalationIncidentKind::CompensationFailure,
            false,
        ),
        (
            EscalatedDurableJobState::FinalizerBlocked,
            OperatorEscalationIncidentKind::CompensationFailure,
            false,
        ),
    ];

    // Act
    let host_anchors = (
        EscalationProtocolProfile::HostOnly.expected_caip2_namespace(),
        EscalationProtocolProfile::HostOnly.expected_principal_form(),
        EscalationProtocolProfile::HostOnly.expected_entitlement_form(),
    );
    let evm_anchors = (
        EscalationProtocolProfile::BaseEvm.expected_caip2_namespace(),
        EscalationProtocolProfile::BaseEvm.expected_principal_form(),
        EscalationProtocolProfile::BaseEvm.expected_entitlement_form(),
    );
    let pq_anchors = (
        EscalationProtocolProfile::ChainPq.expected_caip2_namespace(),
        EscalationProtocolProfile::ChainPq.expected_principal_form(),
        EscalationProtocolProfile::ChainPq.expected_entitlement_form(),
    );

    // Assert
    for (incident, scope, expected) in scope_cases {
        assert_eq!(incident.admits_idempotency_scope(scope), expected);
    }
    for (state, incident, expected) in job_state_cases {
        assert_eq!(state.is_admitted_for_incident(incident), expected);
    }
    assert_eq!(host_anchors, (None, None, None));
    assert_eq!(
        evm_anchors,
        (
            Some(Caip2ChainNamespace::Eip155),
            Some(PrincipalIdFormDescriptor::EvmBytes20),
            Some(EntitlementIdFormDescriptor::EvmUint256),
        )
    );
    assert_eq!(
        pq_anchors,
        (
            Some(Caip2ChainNamespace::ChainPq),
            Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            Some(EntitlementIdFormDescriptor::ProtocolBytes64),
        )
    );
} // incident_kind_protocol_profile_and_durable_job_state_enforce_closed_policy_matrices
