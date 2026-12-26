//! Unit tests for closed-set reconciliation identifiers, escalation classification, declaration-only `Debug`, and deterministic `Ord`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::SeedHostIdentifier;

use super::interface::{
    SeedHostReconcileDomain, SeedHostReconcileErrorKind, SeedHostReconcileFailureDisposition,
    SeedHostReconcileOutputViolationKind, SeedHostReconcileResolutionKind,
    SeedHostReconcileValidationError, SeedHostStoreRecordIntegrityKind, SharedSeedHostPort,
};
use super::mock::{
    SeedHostReconcileDepsOverrides, SeedHostReconcileParamsOverrides,
    SeedHostReconcilePayloadOverrides, build_seed_host_reconcile_deps,
    build_seed_host_reconcile_params, build_seed_host_reconcile_payload,
    build_seed_host_reconcile_registered_member,
};
use super::test_harness::{ScriptedSeedHostPort, TEST_PRIVATE_SENTINEL};

struct IdRow<T> {
    canonical: &'static str,
    rendered: String,
    code: u8,
    admissions: [Result<T, SeedHostReconcileValidationError>; 4],
}

struct IdSnap<T: 'static> {
    domain: SeedHostReconcileDomain,
    all: &'static [T],
    code_fn: fn(T) -> u8,
    rows: Vec<IdRow<T>>,
    refusals: [Result<T, SeedHostReconcileValidationError>; 3],
    ordered: Vec<T>,
}

fn eval_id<T>(
    domain: SeedHostReconcileDomain,
    all: &'static [T],
    expected: &[(T, &'static str, u8)],
    name_fn: fn(T) -> &'static str,
    code_fn: fn(T) -> u8,
    try_name_fn: fn(&str) -> Result<T, SeedHostReconcileValidationError>,
    try_code_fn: fn(u8) -> Result<T, SeedHostReconcileValidationError>,
) -> IdSnap<T>
where
    T: Copy
        + Ord
        + Display
        + TryFrom<&'static str, Error = SeedHostReconcileValidationError>
        + TryFrom<u8, Error = SeedHostReconcileValidationError>,
{
    let rows = expected
        .iter()
        .map(|(v, exp_name, exp_code)| IdRow {
            canonical: name_fn(*v),
            rendered: v.to_string(),
            code: code_fn(*v),
            admissions: [
                try_name_fn(exp_name),
                T::try_from(*exp_name),
                try_code_fn(*exp_code),
                T::try_from(*exp_code),
            ],
        })
        .collect();
    let refusals = [
        try_name_fn("unrecognized_reconcile_token"),
        try_code_fn(0_u8),
        try_code_fn(u8::MAX),
    ];
    let ordered = all
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    IdSnap {
        domain,
        all,
        code_fn,
        rows,
        refusals,
        ordered,
    }
}

fn assert_id<T: Copy + Ord + std::fmt::Debug>(
    expected: &[(T, &'static str, u8)],
    snap: &IdSnap<T>,
) {
    assert_eq!(snap.all.len(), expected.len());
    for ((variant, exp_name, exp_code), row) in expected.iter().zip(&snap.rows) {
        assert_eq!(
            (row.canonical, row.rendered.as_str(), row.code),
            (*exp_name, *exp_name, *exp_code)
        );
        assert_eq!(
            row.admissions,
            [Ok(*variant), Ok(*variant), Ok(*variant), Ok(*variant)]
        );
    }
    assert_eq!(
        snap.refusals,
        [
            Err(SeedHostReconcileValidationError::UnknownIdentifierName {
                domain: snap.domain,
                unrecognized_name: String::from("unrecognized_reconcile_token"),
            }),
            Err(SeedHostReconcileValidationError::UnknownWireCode {
                domain: snap.domain,
                wire_code: 0_u8,
            }),
            Err(SeedHostReconcileValidationError::UnknownWireCode {
                domain: snap.domain,
                wire_code: u8::MAX,
            }),
        ]
    );
    assert_eq!(snap.ordered.as_slice(), snap.all);
    for pair in snap.all.windows(2) {
        if let [prev, curr] = pair {
            assert!(prev < curr);
            assert!((snap.code_fn)(*prev) < (snap.code_fn)(*curr));
        }
    }
}

/// Covers: XA-03@v3, SW-03@v3, BRANCH-IDENTIFIER-CANONICAL-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE, BRANCH-CLOSED-SET-AND-PARAM-ORDER
/// Contract: all six closed-set reconciliation identifier enums map canonical snake-case names and nonzero wire codes in strictly ascending Ord order while refusing unknown text, zero wire codes, and out-of-range wire codes under their owning domain.
/// Arrange: expected (variant, canonical_name, wire_code) tables for all six reconciliation identifier enums.
/// Act: exercise name, Display, wire_code, try_from_name, TryFrom<&str>, try_from_wire_code, TryFrom<u8>, and BTreeSet ordering on each table.
/// Assert: every canonical spelling and wire code round-trips, unknown text and 0/255 fail closed with typed UnknownIdentifierName/UnknownWireCode, and BTreeSet reproduces each ALL slice in ascending Ord and wire_code order.
#[test]
fn reconcile_identifiers_round_trip_names_wire_codes_and_order() {
    // Arrange
    use SeedHostReconcileFailureDisposition::{
        AlreadySettledFailureReplay, CallerOrPlanRefusal, ContendedOrSupersededLease,
        RetryableInFlightOrTransient, UnresolvableEscalationRequired,
    };
    use SeedHostReconcileOutputViolationKind::{
        EffectiveHoldingKindMismatch, EvictedRootRoleOutsideScope, MissingExpectedOutputSlot,
        OperationMismatch, OutputFormDescriptorMismatch, ProductReceiptDecodeFailed,
        ProvisionalCustodyStateMismatch, UnexpectedPopulatedOutputSlot,
    };
    use SeedHostStoreRecordIntegrityKind::{
        CustodyPayloadConformanceFailed, CustodySlotCountMismatch, CustodySlotFormMismatch,
        CustodySlotIndexMismatch, DeduplicationIdentityDerivationFailed,
        DeduplicationPayloadConformanceFailed, DeduplicationSchemeMismatch,
        ForeignDeduplicationDomain, NamespaceMismatch, NonMonotonicFencingGrant,
        SettledOutcomeFormMismatch, StageKeyMismatch, UnexpectedStoreOutputVariant,
    };
    let domain_cases = [
        (SeedHostReconcileDomain::Domain, "domain", 1_u8),
        (
            SeedHostReconcileDomain::ResolutionKind,
            "resolution_kind",
            2_u8,
        ),
        (
            SeedHostReconcileDomain::FailureDisposition,
            "failure_disposition",
            3_u8,
        ),
        (SeedHostReconcileDomain::ErrorKind, "error_kind", 4_u8),
        (
            SeedHostReconcileDomain::IntegrityKind,
            "integrity_kind",
            5_u8,
        ),
        (
            SeedHostReconcileDomain::OutputViolationKind,
            "output_violation_kind",
            6_u8,
        ),
    ];
    let resolution_cases = [
        (
            SeedHostReconcileResolutionKind::ReconciledInFlight,
            "reconciled_in_flight",
            1_u8,
        ),
        (
            SeedHostReconcileResolutionKind::AlreadySettledReplay,
            "already_settled_replay",
            2_u8,
        ),
    ];
    let disposition_cases = [
        (CallerOrPlanRefusal, "caller_or_plan_refusal", 1_u8),
        (
            ContendedOrSupersededLease,
            "contended_or_superseded_lease",
            2_u8,
        ),
        (
            AlreadySettledFailureReplay,
            "already_settled_failure_replay",
            3_u8,
        ),
        (
            RetryableInFlightOrTransient,
            "retryable_in_flight_or_transient",
            4_u8,
        ),
        (
            UnresolvableEscalationRequired,
            "unresolvable_escalation_required",
            5_u8,
        ),
    ];
    let error_kind_cases = [
        (
            SeedHostReconcileErrorKind::UnselectedMember,
            "unselected_member",
            1_u8,
        ),
        (SeedHostReconcileErrorKind::Validation, "validation", 2_u8),
        (SeedHostReconcileErrorKind::Acceptance, "acceptance", 3_u8),
        (
            SeedHostReconcileErrorKind::IdempotencyStore,
            "idempotency_store",
            4_u8,
        ),
        (
            SeedHostReconcileErrorKind::StoreRecordIntegrity,
            "store_record_integrity",
            5_u8,
        ),
        (
            SeedHostReconcileErrorKind::SeedHostPort,
            "seed_host_port",
            6_u8,
        ),
        (
            SeedHostReconcileErrorKind::EmittedOutputViolation,
            "emitted_output_violation",
            7_u8,
        ),
    ];
    let integrity_cases = [
        (
            UnexpectedStoreOutputVariant,
            "unexpected_store_output_variant",
            1_u8,
        ),
        (StageKeyMismatch, "stage_key_mismatch", 2_u8),
        (NamespaceMismatch, "namespace_mismatch", 3_u8),
        (
            SettledOutcomeFormMismatch,
            "settled_outcome_form_mismatch",
            4_u8,
        ),
        (
            NonMonotonicFencingGrant,
            "non_monotonic_fencing_grant",
            5_u8,
        ),
        (
            CustodySlotCountMismatch,
            "custody_slot_count_mismatch",
            6_u8,
        ),
        (
            CustodySlotIndexMismatch,
            "custody_slot_index_mismatch",
            7_u8,
        ),
        (CustodySlotFormMismatch, "custody_slot_form_mismatch", 8_u8),
        (
            CustodyPayloadConformanceFailed,
            "custody_payload_conformance_failed",
            9_u8,
        ),
        (
            ForeignDeduplicationDomain,
            "foreign_deduplication_domain",
            10_u8,
        ),
        (
            DeduplicationSchemeMismatch,
            "deduplication_scheme_mismatch",
            11_u8,
        ),
        (
            DeduplicationPayloadConformanceFailed,
            "deduplication_payload_conformance_failed",
            12_u8,
        ),
        (
            DeduplicationIdentityDerivationFailed,
            "deduplication_identity_derivation_failed",
            13_u8,
        ),
    ];
    let violation_cases = [
        (OperationMismatch, "operation_mismatch", 1_u8),
        (
            MissingExpectedOutputSlot,
            "missing_expected_output_slot",
            2_u8,
        ),
        (
            UnexpectedPopulatedOutputSlot,
            "unexpected_populated_output_slot",
            3_u8,
        ),
        (
            OutputFormDescriptorMismatch,
            "output_form_descriptor_mismatch",
            4_u8,
        ),
        (
            ProvisionalCustodyStateMismatch,
            "provisional_custody_state_mismatch",
            5_u8,
        ),
        (
            EffectiveHoldingKindMismatch,
            "effective_holding_kind_mismatch",
            6_u8,
        ),
        (
            EvictedRootRoleOutsideScope,
            "evicted_root_role_outside_scope",
            7_u8,
        ),
        (
            ProductReceiptDecodeFailed,
            "product_receipt_decode_failed",
            8_u8,
        ),
    ];

    // Act
    let domain_snap = eval_id(
        SeedHostReconcileDomain::Domain,
        &SeedHostReconcileDomain::ALL,
        &domain_cases,
        SeedHostReconcileDomain::name,
        SeedHostReconcileDomain::wire_code,
        SeedHostReconcileDomain::try_from_name,
        SeedHostReconcileDomain::try_from_wire_code,
    );
    let resolution_snap = eval_id(
        SeedHostReconcileDomain::ResolutionKind,
        &SeedHostReconcileResolutionKind::ALL,
        &resolution_cases,
        SeedHostReconcileResolutionKind::name,
        SeedHostReconcileResolutionKind::wire_code,
        SeedHostReconcileResolutionKind::try_from_name,
        SeedHostReconcileResolutionKind::try_from_wire_code,
    );
    let disposition_snap = eval_id(
        SeedHostReconcileDomain::FailureDisposition,
        &SeedHostReconcileFailureDisposition::ALL,
        &disposition_cases,
        SeedHostReconcileFailureDisposition::name,
        SeedHostReconcileFailureDisposition::wire_code,
        SeedHostReconcileFailureDisposition::try_from_name,
        SeedHostReconcileFailureDisposition::try_from_wire_code,
    );
    let error_kind_snap = eval_id(
        SeedHostReconcileDomain::ErrorKind,
        &SeedHostReconcileErrorKind::ALL,
        &error_kind_cases,
        SeedHostReconcileErrorKind::name,
        SeedHostReconcileErrorKind::wire_code,
        SeedHostReconcileErrorKind::try_from_name,
        SeedHostReconcileErrorKind::try_from_wire_code,
    );
    let integrity_snap = eval_id(
        SeedHostReconcileDomain::IntegrityKind,
        &SeedHostStoreRecordIntegrityKind::ALL,
        &integrity_cases,
        SeedHostStoreRecordIntegrityKind::name,
        SeedHostStoreRecordIntegrityKind::wire_code,
        SeedHostStoreRecordIntegrityKind::try_from_name,
        SeedHostStoreRecordIntegrityKind::try_from_wire_code,
    );
    let violation_snap = eval_id(
        SeedHostReconcileDomain::OutputViolationKind,
        &SeedHostReconcileOutputViolationKind::ALL,
        &violation_cases,
        SeedHostReconcileOutputViolationKind::name,
        SeedHostReconcileOutputViolationKind::wire_code,
        SeedHostReconcileOutputViolationKind::try_from_name,
        SeedHostReconcileOutputViolationKind::try_from_wire_code,
    );

    // Assert
    assert_id(&domain_cases, &domain_snap);
    assert_id(&resolution_cases, &resolution_snap);
    assert_id(&disposition_cases, &disposition_snap);
    assert_id(&error_kind_cases, &error_kind_snap);
    assert_id(&integrity_cases, &integrity_snap);
    assert_id(&violation_cases, &violation_snap);
} // reconcile_identifiers_round_trip_names_wire_codes_and_order

/// Covers: XA-03@v3, BRANCH-FAILURE-DISPOSITION-ESCALATION-CLASSIFICATION
/// Contract: SeedHostReconcileFailureDisposition::requires_operator_escalation returns true solely for UnresolvableEscalationRequired and false for all other four variants.
/// Arrange: all five closed SeedHostReconcileFailureDisposition variants paired with expected boolean escalation flags.
/// Act: evaluate requires_operator_escalation across every variant.
/// Assert: only UnresolvableEscalationRequired returns true.
#[test]
fn failure_disposition_escalates_only_on_unresolvable_escalation_required() {
    // Arrange
    let cases = [
        (
            SeedHostReconcileFailureDisposition::CallerOrPlanRefusal,
            false,
        ),
        (
            SeedHostReconcileFailureDisposition::ContendedOrSupersededLease,
            false,
        ),
        (
            SeedHostReconcileFailureDisposition::AlreadySettledFailureReplay,
            false,
        ),
        (
            SeedHostReconcileFailureDisposition::RetryableInFlightOrTransient,
            false,
        ),
        (
            SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired,
            true,
        ),
    ];

    // Act
    let actual: Vec<(SeedHostReconcileFailureDisposition, bool)> = cases
        .iter()
        .map(|(disposition, _)| (*disposition, disposition.requires_operator_escalation()))
        .collect();

    // Assert
    assert_eq!(actual.as_slice(), cases.as_slice());
} // failure_disposition_escalates_only_on_unresolvable_escalation_required

/// Covers: XA-03@v3, SW-03@v3, BRANCH-REGISTERED-MEMBER-DEBUG-DECLARATION-ONLY
/// Contract: SeedHostReconcileRegisteredMember and SeedHostReconcileDeps format declaration metadata alone via Debug without requiring Debug on dyn ISeedHostPort or exposing private adapter state.
/// Arrange: a non-Debug ScriptedSeedHostPort holding TEST_PRIVATE_SENTINEL wrapped in SeedHostReconcileRegisteredMember and SeedHostReconcileDeps.
/// Act: format both values using std::fmt::Debug.
/// Assert: Debug output names SeedHostReconcileRegisteredMember, SeedHostReconcileDeps, and Owned declaration fields while excluding TEST_PRIVATE_SENTINEL.
#[test]
fn registered_member_and_deps_debug_format_declaration_only() {
    // Arrange
    let port: SharedSeedHostPort = ScriptedSeedHostPort::new(SeedHostIdentifier::Owned, Vec::new());
    let member = build_seed_host_reconcile_registered_member(port, Default::default());
    let deps = build_seed_host_reconcile_deps(SeedHostReconcileDepsOverrides {
        seed_hosts: Some(BTreeMap::from([(
            SeedHostIdentifier::Owned,
            member.clone(),
        )])),
        ..Default::default()
    });

    // Act
    let member_debug = format!("{member:?}");
    let deps_debug = format!("{deps:?}");

    // Assert
    assert!(member_debug.contains("SeedHostReconcileRegisteredMember"));
    assert!(member_debug.contains("declaration"));
    assert!(member_debug.contains("Owned"));
    assert!(!member_debug.contains(TEST_PRIVATE_SENTINEL));
    assert!(deps_debug.contains("SeedHostReconcileDeps"));
    assert!(!deps_debug.contains(TEST_PRIVATE_SENTINEL));
} // registered_member_and_deps_debug_format_declaration_only

/// Covers: XA-03@v3, SW-03@v3, BRANCH-CLOSED-SET-AND-PARAM-ORDER
/// Contract: SeedHostReconcileParams and SeedHostReconcilePayload maintain deterministic total Ord ordering in BTreeSet by fields in declaration order.
/// Arrange: Owned vs Rqbit SeedHostReconcileParams and two SeedHostReconcilePayload values differing in stage_key correlation_id.
/// Act: insert both pairs into BTreeSet in reverse order.
/// Assert: BTreeSet yields Owned before Rqbit and lower stage_key ahead of higher stage_key.
#[test]
fn params_and_payload_order_deterministically_in_btree_set() {
    // Arrange
    let owned_params = build_seed_host_reconcile_params(SeedHostReconcileParamsOverrides {
        seed_host_identifier: Some(SeedHostIdentifier::Owned),
        ..Default::default()
    });
    let rqbit_params = build_seed_host_reconcile_params(SeedHostReconcileParamsOverrides {
        seed_host_identifier: Some(SeedHostIdentifier::Rqbit),
        ..Default::default()
    });
    let low_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([0x10_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x20_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_000_000_u64),
    });
    let high_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([0x90_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x20_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_000_000_u64),
    });
    let low_payload = build_seed_host_reconcile_payload(SeedHostReconcilePayloadOverrides {
        stage_key: Some(low_key),
        ..Default::default()
    });
    let high_payload = build_seed_host_reconcile_payload(SeedHostReconcilePayloadOverrides {
        stage_key: Some(high_key),
        ..Default::default()
    });

    // Act
    let ordered_params: Vec<_> = BTreeSet::from([rqbit_params.clone(), owned_params.clone()])
        .into_iter()
        .collect();
    let ordered_payloads: Vec<_> = BTreeSet::from([high_payload, low_payload])
        .into_iter()
        .collect();

    // Assert
    assert_eq!(ordered_params, vec![owned_params, rqbit_params]);
    assert_eq!(ordered_payloads, vec![low_payload, high_payload]);
} // params_and_payload_order_deterministically_in_btree_set
