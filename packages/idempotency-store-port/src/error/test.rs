//! Unit tests proving closed error identifiers and disposition recovery rules in [`super`].

use std::collections::BTreeSet;

use super::interface::{
    IdempotencyStoreCauseKind, IdempotencyStoreDisposition, IdempotencyStoreErrorBuildReason,
    IdempotencyStoreErrorDomain, IdempotencyStoreRefusalKind, IdempotencyStoreSlotKind,
    InternalAdmissionReturn,
};

#[derive(Clone, Copy)]
struct IdentifierExpectedRow<T> {
    case_name: &'static str,
    variant: T,
    expected_name: &'static str,
    expected_code: u8,
}

struct IdentifierContractSpec<'a, T> {
    all: &'a [T],
    rows: &'a [IdentifierExpectedRow<T>],
    domain: IdempotencyStoreErrorDomain,
    name_of: fn(T) -> &'static str,
    wire_of: fn(T) -> u8,
    from_name: fn(&str) -> InternalAdmissionReturn<T>,
    from_wire: fn(u8) -> InternalAdmissionReturn<T>,
}

fn assert_error_identifier_contract<T>(spec: IdentifierContractSpec<'_, T>)
where
    T: Copy
        + Eq
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = IdempotencyStoreErrorBuildReason>
        + TryFrom<u8, Error = IdempotencyStoreErrorBuildReason>,
{
    assert_eq!(spec.all.len(), spec.rows.len());
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();
    for (actual_variant, row) in spec.all.iter().copied().zip(spec.rows.iter().copied()) {
        let case_name = row.case_name;
        assert_eq!(actual_variant, row.variant, "{case_name}");
        assert_eq!(
            (spec.name_of)(row.variant),
            row.expected_name,
            "{case_name}"
        );
        assert_eq!(
            (spec.wire_of)(row.variant),
            row.expected_code,
            "{case_name}"
        );
        assert_ne!(row.expected_code, 0_u8, "{case_name}");
        assert!(seen_names.insert(row.expected_name), "{case_name}");
        assert!(seen_codes.insert(row.expected_code), "{case_name}");
        assert_eq!(
            (spec.from_name)(row.expected_name),
            Ok(row.variant),
            "BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME: {case_name}"
        );
        assert_eq!(
            T::try_from(row.expected_name),
            Ok(row.variant),
            "BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME: {case_name}"
        );
        assert_eq!(
            (spec.from_wire)(row.expected_code),
            Ok(row.variant),
            "BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE: {case_name}"
        );
        assert_eq!(
            T::try_from(row.expected_code),
            Ok(row.variant),
            "BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE: {case_name}"
        );
    }

    let unknown_case =
        "BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME: unrecognized spelling fails closed";
    let unknown_spelling = "unrecognized_error_identifier";
    let expected_name_err = Err(IdempotencyStoreErrorBuildReason::UnknownIdentifierName {
        domain: spec.domain,
        unrecognized_name: unknown_spelling.to_owned(),
    });
    assert_eq!(
        (spec.from_name)(unknown_spelling),
        expected_name_err,
        "{unknown_case}"
    );
    assert_eq!(
        T::try_from(unknown_spelling),
        expected_name_err,
        "{unknown_case}"
    );

    let zero_case =
        "BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE: reserved 0_u8 wire code refused";
    let max_case =
        "BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE: out-of-range u8::MAX wire code refused";
    assert_eq!(
        (spec.from_wire)(0_u8),
        Err(IdempotencyStoreErrorBuildReason::UnknownWireCode {
            domain: spec.domain,
            wire_code: 0_u8,
        }),
        "{zero_case}"
    );
    assert_eq!(
        T::try_from(u8::MAX),
        Err(IdempotencyStoreErrorBuildReason::UnknownWireCode {
            domain: spec.domain,
            wire_code: u8::MAX,
        }),
        "{max_case}"
    );
}

/// Covers: XA-03, BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every closed error identifier maps ALL variants to distinct snake-case spellings and nonzero wire codes, admits known spellings and codes, and refuses unknown spellings and 0/out-of-range codes with whole typed errors.
/// Arrange: ALL slices and expected (variant, spelling, wire_code) tables across all five wire-coded error identifier sets.
/// Act: invoke name, wire_code, try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across every variant and invalid boundary input.
/// Assert: every variant round-trips its declared spelling and wire code while unknown names and invalid wire codes equal UnknownIdentifierName and UnknownWireCode for the target domain.
#[test]
fn closed_error_identifiers_round_trip_spellings_and_wire_codes_and_refuse_unknown_inputs() {
    // Arrange
    let domain_rows = [
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: Domain",
            variant: IdempotencyStoreErrorDomain::Domain,
            expected_name: "domain",
            expected_code: 1_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: FailureDisposition",
            variant: IdempotencyStoreErrorDomain::FailureDisposition,
            expected_name: "failure_disposition",
            expected_code: 2_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: StoreSlot",
            variant: IdempotencyStoreErrorDomain::StoreSlot,
            expected_name: "store_slot",
            expected_code: 3_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: CauseKind",
            variant: IdempotencyStoreErrorDomain::CauseKind,
            expected_name: "cause_kind",
            expected_code: 4_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: RefusalKind",
            variant: IdempotencyStoreErrorDomain::RefusalKind,
            expected_name: "refusal_kind",
            expected_code: 5_u8,
        },
    ];
    let disposition_rows = [
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: ValueRefusal",
            variant: IdempotencyStoreDisposition::ValueRefusal,
            expected_name: "value_refusal",
            expected_code: 1_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: PreEffectFailure",
            variant: IdempotencyStoreDisposition::PreEffectFailure,
            expected_name: "pre_effect_failure",
            expected_code: 2_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: SettledPostEffectFailure",
            variant: IdempotencyStoreDisposition::SettledPostEffectFailure,
            expected_name: "settled_post_effect_failure",
            expected_code: 3_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: AmbiguousInFlightFailure",
            variant: IdempotencyStoreDisposition::AmbiguousInFlightFailure,
            expected_name: "ambiguous_in_flight_failure",
            expected_code: 4_u8,
        },
    ];
    let slot_rows = [
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: HolderNamespace",
            variant: IdempotencyStoreSlotKind::HolderNamespace,
            expected_name: "holder_namespace",
            expected_code: 1_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: TargetTable",
            variant: IdempotencyStoreSlotKind::TargetTable,
            expected_name: "target_table",
            expected_code: 2_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: OperationInputForm",
            variant: IdempotencyStoreSlotKind::OperationInputForm,
            expected_name: "operation_input_form",
            expected_code: 3_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: TimingWindow",
            variant: IdempotencyStoreSlotKind::TimingWindow,
            expected_name: "timing_window",
            expected_code: 4_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: InputFingerprintRecord",
            variant: IdempotencyStoreSlotKind::InputFingerprintRecord,
            expected_name: "input_fingerprint_record",
            expected_code: 5_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: SingleUseCustodyBatch",
            variant: IdempotencyStoreSlotKind::SingleUseCustodyBatch,
            expected_name: "single_use_custody_batch",
            expected_code: 6_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: ServiceDeduplicationSlot",
            variant: IdempotencyStoreSlotKind::ServiceDeduplicationSlot,
            expected_name: "service_deduplication_slot",
            expected_code: 7_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: OutcomeRecordEnvelope",
            variant: IdempotencyStoreSlotKind::OutcomeRecordEnvelope,
            expected_name: "outcome_record_envelope",
            expected_code: 8_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: SagaProgressCheckpoint",
            variant: IdempotencyStoreSlotKind::SagaProgressCheckpoint,
            expected_name: "saga_progress_checkpoint",
            expected_code: 9_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: EmittedOutputForm",
            variant: IdempotencyStoreSlotKind::EmittedOutputForm,
            expected_name: "emitted_output_form",
            expected_code: 10_u8,
        },
    ];
    let cause_rows = [
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: MemberSource",
            variant: IdempotencyStoreCauseKind::MemberSource,
            expected_name: "member_source",
            expected_code: 1_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: RefusalDetail",
            variant: IdempotencyStoreCauseKind::RefusalDetail,
            expected_name: "refusal_detail",
            expected_code: 2_u8,
        },
    ];
    let refusal_rows = [
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: ReceiptFormRefusal",
            variant: IdempotencyStoreRefusalKind::ReceiptFormRefusal,
            expected_name: "receipt_form_refusal",
            expected_code: 1_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: UnselectedIdentifier",
            variant: IdempotencyStoreRefusalKind::UnselectedIdentifier,
            expected_name: "unselected_identifier",
            expected_code: 2_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: LiveLeaseConflict",
            variant: IdempotencyStoreRefusalKind::LiveLeaseConflict,
            expected_name: "live_lease_conflict",
            expected_code: 3_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: SupersededFencingToken",
            variant: IdempotencyStoreRefusalKind::SupersededFencingToken,
            expected_name: "superseded_fencing_token",
            expected_code: 4_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: LeaseLapsed",
            variant: IdempotencyStoreRefusalKind::LeaseLapsed,
            expected_name: "lease_lapsed",
            expected_code: 5_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: KeyPayloadMismatch",
            variant: IdempotencyStoreRefusalKind::KeyPayloadMismatch,
            expected_name: "key_payload_mismatch",
            expected_code: 6_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: RecordNotFound",
            variant: IdempotencyStoreRefusalKind::RecordNotFound,
            expected_name: "record_not_found",
            expected_code: 7_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: RecordNotSettled",
            variant: IdempotencyStoreRefusalKind::RecordNotSettled,
            expected_name: "record_not_settled",
            expected_code: 8_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: RecordAlreadySettled",
            variant: IdempotencyStoreRefusalKind::RecordAlreadySettled,
            expected_name: "record_already_settled",
            expected_code: 9_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: AlreadyClaimedSingleUseOutput",
            variant: IdempotencyStoreRefusalKind::AlreadyClaimedSingleUseOutput,
            expected_name: "already_claimed_single_use_output",
            expected_code: 10_u8,
        },
        IdentifierExpectedRow {
            case_name: "BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE: ReplayedFailure",
            variant: IdempotencyStoreRefusalKind::ReplayedFailure,
            expected_name: "replayed_failure",
            expected_code: 11_u8,
        },
    ];

    // Act
    let cause_codes = IdempotencyStoreCauseKind::ALL.map(IdempotencyStoreCauseKind::wire_code);

    // Assert
    assert_eq!(cause_codes, [1_u8, 2_u8]);
    assert_error_identifier_contract(IdentifierContractSpec {
        all: &IdempotencyStoreErrorDomain::ALL,
        rows: &domain_rows,
        domain: IdempotencyStoreErrorDomain::Domain,
        name_of: IdempotencyStoreErrorDomain::name,
        wire_of: IdempotencyStoreErrorDomain::wire_code,
        from_name: IdempotencyStoreErrorDomain::try_from_name,
        from_wire: IdempotencyStoreErrorDomain::try_from_wire_code,
    });
    assert_error_identifier_contract(IdentifierContractSpec {
        all: &IdempotencyStoreDisposition::ALL,
        rows: &disposition_rows,
        domain: IdempotencyStoreErrorDomain::FailureDisposition,
        name_of: IdempotencyStoreDisposition::name,
        wire_of: IdempotencyStoreDisposition::wire_code,
        from_name: IdempotencyStoreDisposition::try_from_name,
        from_wire: IdempotencyStoreDisposition::try_from_wire_code,
    });
    assert_error_identifier_contract(IdentifierContractSpec {
        all: &IdempotencyStoreSlotKind::ALL,
        rows: &slot_rows,
        domain: IdempotencyStoreErrorDomain::StoreSlot,
        name_of: IdempotencyStoreSlotKind::name,
        wire_of: IdempotencyStoreSlotKind::wire_code,
        from_name: IdempotencyStoreSlotKind::try_from_name,
        from_wire: IdempotencyStoreSlotKind::try_from_wire_code,
    });
    assert_error_identifier_contract(IdentifierContractSpec {
        all: &IdempotencyStoreCauseKind::ALL,
        rows: &cause_rows,
        domain: IdempotencyStoreErrorDomain::CauseKind,
        name_of: IdempotencyStoreCauseKind::name,
        wire_of: IdempotencyStoreCauseKind::wire_code,
        from_name: IdempotencyStoreCauseKind::try_from_name,
        from_wire: IdempotencyStoreCauseKind::try_from_wire_code,
    });
    assert_error_identifier_contract(IdentifierContractSpec {
        all: &IdempotencyStoreRefusalKind::ALL,
        rows: &refusal_rows,
        domain: IdempotencyStoreErrorDomain::RefusalKind,
        name_of: IdempotencyStoreRefusalKind::name,
        wire_of: IdempotencyStoreRefusalKind::wire_code,
        from_name: IdempotencyStoreRefusalKind::try_from_name,
        from_wire: IdempotencyStoreRefusalKind::try_from_wire_code,
    });
} // closed_error_identifiers_round_trip_spellings_and_wire_codes_and_refuse_unknown_inputs

struct DispositionRecoveryRow {
    case_name: &'static str,
    disposition: IdempotencyStoreDisposition,
    expected_permits_recovery: bool,
}

/// Covers: XA-03, BRANCH-DISPOSITION-PERMITS-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY
/// Contract: IdempotencyStoreDisposition::permits_single_use_recovery returns true on ValueRefusal and PreEffectFailure and false on SettledPostEffectFailure and AmbiguousInFlightFailure.
/// Arrange: table of all four closed IdempotencyStoreDisposition variants prefixed by their proven BRANCH-* tags.
/// Act: evaluate permits_single_use_recovery on each row's disposition.
/// Assert: each row equals its declared boolean recovery eligibility.
#[test]
fn disposition_permits_single_use_recovery_only_on_pre_custody_dispositions() {
    // Arrange
    let rows = [
        DispositionRecoveryRow {
            case_name: "BRANCH-DISPOSITION-PERMITS-SINGLE-USE-RECOVERY: ValueRefusal admits recovery",
            disposition: IdempotencyStoreDisposition::ValueRefusal,
            expected_permits_recovery: true,
        },
        DispositionRecoveryRow {
            case_name: "BRANCH-DISPOSITION-PERMITS-SINGLE-USE-RECOVERY: PreEffectFailure admits recovery",
            disposition: IdempotencyStoreDisposition::PreEffectFailure,
            expected_permits_recovery: true,
        },
        DispositionRecoveryRow {
            case_name: "BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY: SettledPostEffectFailure forbids recovery",
            disposition: IdempotencyStoreDisposition::SettledPostEffectFailure,
            expected_permits_recovery: false,
        },
        DispositionRecoveryRow {
            case_name: "BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY: AmbiguousInFlightFailure forbids recovery",
            disposition: IdempotencyStoreDisposition::AmbiguousInFlightFailure,
            expected_permits_recovery: false,
        },
    ];

    for row in &rows {
        // Act
        let actual = row.disposition.permits_single_use_recovery();

        // Assert
        assert_eq!(actual, row.expected_permits_recovery, "{}", row.case_name);
    }
} // disposition_permits_single_use_recovery_only_on_pre_custody_dispositions
