//! Unit tests covering boundary text and wire-code admissions for all wire-coded closed identifiers in [`super`].

use super::{
    PlatformPathsDisposition, PlatformPathsErrorAdmissionError, PlatformPathsErrorDomain,
    PlatformPathsFailedCapability, PlatformPathsRecoveryAction,
};

struct ValidAdmissionOutcome<T> {
    expected: T,
    by_fn: Result<T, PlatformPathsErrorAdmissionError>,
    by_trait: Result<T, PlatformPathsErrorAdmissionError>,
}

struct InvalidNameOutcome<T> {
    by_fn: Result<T, PlatformPathsErrorAdmissionError>,
    by_trait: Result<T, PlatformPathsErrorAdmissionError>,
}

struct InvalidWireCodeOutcome<T> {
    wire_code: u8,
    by_fn: Result<T, PlatformPathsErrorAdmissionError>,
    by_trait: Result<T, PlatformPathsErrorAdmissionError>,
}

struct NameAdmissionBatch<T> {
    valid: Vec<ValidAdmissionOutcome<T>>,
    invalid: Vec<InvalidNameOutcome<T>>,
}

struct WireCodeAdmissionBatch<T> {
    valid: Vec<ValidAdmissionOutcome<T>>,
    invalid: Vec<InvalidWireCodeOutcome<T>>,
}

fn collect_name_admission_outcomes<T>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    try_from_name_fn: fn(&str) -> Result<T, PlatformPathsErrorAdmissionError>,
    cross_domain_spelling: &'static str,
) -> NameAdmissionBatch<T>
where
    T: Copy + TryFrom<&'static str, Error = PlatformPathsErrorAdmissionError>,
{
    let valid = all
        .iter()
        .copied()
        .map(|expected| {
            let spelling = name_fn(expected);
            ValidAdmissionOutcome {
                expected,
                by_fn: try_from_name_fn(spelling),
                by_trait: T::try_from(spelling),
            }
        })
        .collect();
    let invalid = [
        "",
        " ",
        "VALUE_REFUSAL",
        " value_refusal",
        "value_refusal ",
        cross_domain_spelling,
        "unknown_member",
    ]
    .into_iter()
    .map(|candidate| InvalidNameOutcome {
        by_fn: try_from_name_fn(candidate),
        by_trait: T::try_from(candidate),
    })
    .collect();
    NameAdmissionBatch { valid, invalid }
}

fn collect_wire_code_admission_outcomes<T>(
    all: &[T],
    wire_fn: fn(T) -> u8,
    try_from_code_fn: fn(u8) -> Result<T, PlatformPathsErrorAdmissionError>,
    first_out_of_range: u8,
) -> WireCodeAdmissionBatch<T>
where
    T: Copy + TryFrom<u8, Error = PlatformPathsErrorAdmissionError>,
{
    let valid = all
        .iter()
        .copied()
        .map(|expected| {
            let code = wire_fn(expected);
            ValidAdmissionOutcome {
                expected,
                by_fn: try_from_code_fn(code),
                by_trait: T::try_from(code),
            }
        })
        .collect();
    let invalid = [0_u8, first_out_of_range, u8::MAX]
        .into_iter()
        .map(|wire_code| InvalidWireCodeOutcome {
            wire_code,
            by_fn: try_from_code_fn(wire_code),
            by_trait: T::try_from(wire_code),
        })
        .collect();
    WireCodeAdmissionBatch { valid, invalid }
}

fn assert_name_batch<T: Copy + Eq + std::fmt::Debug>(
    batch: NameAdmissionBatch<T>,
    domain: PlatformPathsErrorDomain,
) {
    let expected_err = Err(PlatformPathsErrorAdmissionError::UnrecognizedIdentifierName { domain });
    for item in batch.valid {
        assert_eq!(item.by_fn, Ok(item.expected));
        assert_eq!(item.by_trait, Ok(item.expected));
    }
    for item in batch.invalid {
        assert_eq!(item.by_fn, expected_err);
        assert_eq!(item.by_trait, expected_err);
    }
}

fn assert_wire_code_batch<T: Copy + Eq + std::fmt::Debug>(
    batch: WireCodeAdmissionBatch<T>,
    domain: PlatformPathsErrorDomain,
) {
    for item in batch.valid {
        assert_eq!(item.by_fn, Ok(item.expected));
        assert_eq!(item.by_trait, Ok(item.expected));
    }
    for item in batch.invalid {
        let expected_err = Err(PlatformPathsErrorAdmissionError::OutOfRangeWireCode {
            domain,
            wire_code: item.wire_code,
        });
        assert_eq!(item.by_fn, expected_err);
        assert_eq!(item.by_trait, expected_err);
    }
}

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-ADMIT-NAME-VALID, BRANCH-ADMIT-NAME-UNRECOGNIZED
/// Contract: try_from_name and TryFrom<&str> admit every canonical spelling and fail-closed on empty, padded, uppercase, or cross-domain spellings with UnrecognizedIdentifierName carrying the exact domain.
/// Arrange: ALL variants of all four wire-coded identifiers alongside invalid and cross-domain text literals.
/// Act: invoke try_from_name and TryFrom<&str> on every valid spelling and invalid text case.
/// Assert: every valid spelling round-trips to Ok(member) and every invalid spelling returns Err(UnrecognizedIdentifierName { domain }).
#[test]
fn identifier_name_admission_admits_canonical_spellings_and_refuses_unrecognized_text() {
    // Arrange
    let domains = &PlatformPathsErrorDomain::ALL;
    let dispositions = &PlatformPathsDisposition::ALL;
    let capabilities = &PlatformPathsFailedCapability::ALL;
    let actions = &PlatformPathsRecoveryAction::ALL;

    // Act
    let domain_batch = collect_name_admission_outcomes(
        domains,
        PlatformPathsErrorDomain::name,
        PlatformPathsErrorDomain::try_from_name,
        "value_refusal",
    );
    let disp_batch = collect_name_admission_outcomes(
        dispositions,
        PlatformPathsDisposition::name,
        PlatformPathsDisposition::try_from_name,
        "error_domain",
    );
    let cap_batch = collect_name_admission_outcomes(
        capabilities,
        PlatformPathsFailedCapability::name,
        PlatformPathsFailedCapability::try_from_name,
        "retry_discovery_or_run_repair",
    );
    let act_batch = collect_name_admission_outcomes(
        actions,
        PlatformPathsRecoveryAction::name,
        PlatformPathsRecoveryAction::try_from_name,
        "holder_principal_scope",
    );

    // Assert
    assert_name_batch(domain_batch, PlatformPathsErrorDomain::ErrorDomain);
    assert_name_batch(disp_batch, PlatformPathsErrorDomain::Disposition);
    assert_name_batch(cap_batch, PlatformPathsErrorDomain::FailedCapability);
    assert_name_batch(act_batch, PlatformPathsErrorDomain::RecoveryAction);
} // identifier_name_admission_admits_canonical_spellings_and_refuses_unrecognized_text

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-ADMIT-WIRE-CODE-VALID, BRANCH-ADMIT-WIRE-CODE-OUT-OF-RANGE
/// Contract: try_from_wire_code and TryFrom<u8> admit every declared 1..=N code and fail-closed on 0_u8 and above-maximum wire codes with OutOfRangeWireCode carrying the exact domain and code.
/// Arrange: ALL variants of all four wire-coded identifiers alongside reserved 0_u8, N+1, and u8::MAX.
/// Act: invoke try_from_wire_code and TryFrom<u8> on valid and out-of-range wire codes.
/// Assert: declared codes return Ok(member) and 0_u8, N+1, and u8::MAX return Err(OutOfRangeWireCode { domain, wire_code }).
#[test]
fn identifier_wire_code_admission_admits_declared_range_and_refuses_zero_and_out_of_range() {
    // Arrange
    let domains = &PlatformPathsErrorDomain::ALL;
    let dispositions = &PlatformPathsDisposition::ALL;
    let capabilities = &PlatformPathsFailedCapability::ALL;
    let actions = &PlatformPathsRecoveryAction::ALL;

    // Act
    let domain_batch = collect_wire_code_admission_outcomes(
        domains,
        PlatformPathsErrorDomain::wire_code,
        PlatformPathsErrorDomain::try_from_wire_code,
        5_u8,
    );
    let disp_batch = collect_wire_code_admission_outcomes(
        dispositions,
        PlatformPathsDisposition::wire_code,
        PlatformPathsDisposition::try_from_wire_code,
        5_u8,
    );
    let cap_batch = collect_wire_code_admission_outcomes(
        capabilities,
        PlatformPathsFailedCapability::wire_code,
        PlatformPathsFailedCapability::try_from_wire_code,
        6_u8,
    );
    let act_batch = collect_wire_code_admission_outcomes(
        actions,
        PlatformPathsRecoveryAction::wire_code,
        PlatformPathsRecoveryAction::try_from_wire_code,
        6_u8,
    );

    // Assert
    assert_wire_code_batch(domain_batch, PlatformPathsErrorDomain::ErrorDomain);
    assert_wire_code_batch(disp_batch, PlatformPathsErrorDomain::Disposition);
    assert_wire_code_batch(cap_batch, PlatformPathsErrorDomain::FailedCapability);
    assert_wire_code_batch(act_batch, PlatformPathsErrorDomain::RecoveryAction);
} // identifier_wire_code_admission_admits_declared_range_and_refuses_zero_and_out_of_range
