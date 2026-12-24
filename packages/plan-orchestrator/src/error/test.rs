//! Unit tests for closed-set identifier ordering and spellings, `StageId`/`SlotName` admission, and `ErrorPrimitiveValidationError` secret-free formatting.

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use super::interface::{
    ConfigurationSectionKind, ErrorPrimitiveValidationError, MAX_COMPENSATION_FAILURE_COUNT,
    MAX_CYCLE_PATH_LENGTH, MAX_RECOVERED_SINGLE_USE_INPUT_COUNT, MAX_SLOT_NAME_BYTE_LENGTH,
    MAX_STAGE_ID_BYTE_LENGTH, MissingCompensableHandlerKind, OrchestratorFailureDisposition,
    OrchestratorFamilyIdentifier, OrchestratorRecoveryAction, RecoveredInputOrigin,
    ServiceDeclarationRefusalKind, SlotName, StageFinalityMode, StageId,
};
use super::mock::{
    SlotNameConstructorParamsOverrides, StageIdConstructorParamsOverrides,
    build_slot_name_constructor_params, build_stage_id, build_stage_id_constructor_params,
};

fn assert_thread_safe_error<E: Error + Send + Sync + 'static>() {}

fn assert_strictly_ascending_enum<T: Copy + Ord + std::fmt::Debug>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    label: &str,
) {
    let from_set: Vec<T> = all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(
        from_set.as_slice(),
        all,
        "{label}: BTreeSet order matches ALL"
    );
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1], "{label}: ALL must be strictly ascending");
    }
    let mut seen_names = BTreeSet::new();
    for item in all {
        let spelling = name_fn(*item);
        assert!(!spelling.is_empty(), "{label}: spelling must be non-empty");
        assert!(
            spelling
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_')),
            "{label}: spelling `{spelling}` must be lowercase snake-case"
        );
        assert!(
            seen_names.insert(spelling),
            "{label}: duplicate spelling `{spelling}`"
        );
    }
}

/// Covers: IC-05@v3, SI-10@v2, XA-04@v3, BRANCH-CLOSED-SET-ORDER, BRANCH-FAMILY-ID-SPELLING, BRANCH-RECOVERY-ACTION-SPELLING, BRANCH-DISPOSITION-SPELLING, BRANCH-RECOVERED-ORIGIN-SPELLING, BRANCH-FINALITY-MODE-SPELLING, BRANCH-CONFIG-SECTION-SPELLING, BRANCH-SERVICE-DECL-KIND-SPELLING, BRANCH-MISSING-HANDLER-SPELLING
/// Contract: all eight closed-set identifier enums have strictly ascending Ord order matching ALL and BTreeSet iteration, and each maps every variant to a distinct lowercase snake-case canonical spelling.
/// Arrange: ALL arrays for all eight closed-set identifier enums and exact expected spellings for fixed-set enums.
/// Act: inspect pairwise Ord ordering, BTreeSet iteration order, and name() outputs across every enum.
/// Assert: every ALL array matches BTreeSet order in strictly ascending Ord order with distinct canonical spellings matching the declared counts and names.
#[test]
fn closed_set_identifiers_preserve_strict_order_and_canonical_spellings() {
    // Arrange
    let expected_dispositions = [
        (
            OrchestratorFailureDisposition::ValueRefusal,
            "value_refusal",
        ),
        (
            OrchestratorFailureDisposition::PreEffectFailure,
            "pre_effect_failure",
        ),
        (
            OrchestratorFailureDisposition::SettledPostEffectFailure,
            "settled_post_effect_failure",
        ),
        (
            OrchestratorFailureDisposition::AmbiguousInFlightFailure,
            "ambiguous_in_flight_failure",
        ),
        (
            OrchestratorFailureDisposition::ReplayedFailure,
            "replayed_failure",
        ),
    ];
    let expected_origins = [
        (RecoveredInputOrigin::TriggeringStage, "triggering_stage"),
        (
            RecoveredInputOrigin::UnexecutedDownstreamStage,
            "unexecuted_downstream_stage",
        ),
    ];
    let expected_finalities = [
        (StageFinalityMode::Compensable, "compensable"),
        (StageFinalityMode::Resumable, "resumable"),
        (StageFinalityMode::Terminal, "terminal"),
    ];
    let expected_missing_handlers = [
        (MissingCompensableHandlerKind::Compensation, "compensation"),
        (MissingCompensableHandlerKind::Finalizer, "finalizer"),
        (
            MissingCompensableHandlerKind::CompensationAndFinalizer,
            "compensation_and_finalizer",
        ),
    ];

    // Act
    let family_count = OrchestratorFamilyIdentifier::ALL.len();
    let recovery_count = OrchestratorRecoveryAction::ALL.len();
    let section_count = ConfigurationSectionKind::ALL.len();
    let service_kind_count = ServiceDeclarationRefusalKind::ALL.len();

    // Assert
    assert_eq!(family_count, 46);
    assert_eq!(recovery_count, 8);
    assert_eq!(section_count, 8);
    assert_eq!(service_kind_count, 4);
    assert_strictly_ascending_enum(
        &OrchestratorFamilyIdentifier::ALL,
        OrchestratorFamilyIdentifier::name,
        "OrchestratorFamilyIdentifier",
    );
    assert_strictly_ascending_enum(
        &OrchestratorRecoveryAction::ALL,
        OrchestratorRecoveryAction::name,
        "OrchestratorRecoveryAction",
    );
    assert_strictly_ascending_enum(
        &OrchestratorFailureDisposition::ALL,
        OrchestratorFailureDisposition::name,
        "OrchestratorFailureDisposition",
    );
    assert_strictly_ascending_enum(
        &RecoveredInputOrigin::ALL,
        RecoveredInputOrigin::name,
        "RecoveredInputOrigin",
    );
    assert_strictly_ascending_enum(
        &StageFinalityMode::ALL,
        StageFinalityMode::name,
        "StageFinalityMode",
    );
    assert_strictly_ascending_enum(
        &ConfigurationSectionKind::ALL,
        ConfigurationSectionKind::name,
        "ConfigurationSectionKind",
    );
    assert_strictly_ascending_enum(
        &ServiceDeclarationRefusalKind::ALL,
        ServiceDeclarationRefusalKind::name,
        "ServiceDeclarationRefusalKind",
    );
    assert_strictly_ascending_enum(
        &MissingCompensableHandlerKind::ALL,
        MissingCompensableHandlerKind::name,
        "MissingCompensableHandlerKind",
    );
    for (variant, expected) in expected_dispositions {
        assert_eq!(variant.name(), expected);
    }
    for (variant, expected) in expected_origins {
        assert_eq!(variant.name(), expected);
    }
    for (variant, expected) in expected_finalities {
        assert_eq!(variant.name(), expected);
    }
    for (variant, expected) in expected_missing_handlers {
        assert_eq!(variant.name(), expected);
    }
} // closed_set_identifiers_preserve_strict_order_and_canonical_spellings

/// Covers: IC-05@v3, BRANCH-FAMILY-ID-FROM-NAME-ADMITTED, BRANCH-FAMILY-ID-FROM-NAME-UNKNOWN
/// Contract: OrchestratorFamilyIdentifier::try_from_name round-trips all 46 canonical names and rejects unrecognized spellings with UnknownFamilySpelling carrying only byte length.
/// Arrange: all 46 OrchestratorFamilyIdentifier variants plus a table of unrecognized candidate spellings.
/// Act: call OrchestratorFamilyIdentifier::try_from_name on every canonical spelling and every unrecognized candidate.
/// Assert: every canonical spelling returns Ok(variant) and every unknown spelling returns Err(UnknownFamilySpelling { actual_byte_length }) without echoing untrusted text.
#[test]
fn family_identifier_try_from_name_round_trips_and_rejects_unknown_spellings() {
    // Arrange
    let unknown_cases = [
        ("BRANCH-FAMILY-ID-FROM-NAME-UNKNOWN: empty", ""),
        ("BRANCH-FAMILY-ID-FROM-NAME-UNKNOWN: uppercase", "CHAIN"),
        (
            "BRANCH-FAMILY-ID-FROM-NAME-UNKNOWN: hyphenated",
            "at-rest-cipher",
        ),
        ("BRANCH-FAMILY-ID-FROM-NAME-UNKNOWN: padded", " chain "),
        (
            "BRANCH-FAMILY-ID-FROM-NAME-UNKNOWN: unadmitted_crate",
            "canonical_codec",
        ),
        (
            "BRANCH-FAMILY-ID-FROM-NAME-UNKNOWN: secret_marker",
            "UNTRUSTED_FAMILY_TOKEN",
        ),
    ];

    // Act & Assert
    for family in OrchestratorFamilyIdentifier::ALL {
        let admitted = OrchestratorFamilyIdentifier::try_from_name(family.name());
        assert_eq!(admitted, Ok(family));
    }
    for (case_name, candidate) in unknown_cases {
        let refused = OrchestratorFamilyIdentifier::try_from_name(candidate);
        assert_eq!(
            refused,
            Err(ErrorPrimitiveValidationError::UnknownFamilySpelling {
                actual_byte_length: candidate.len(),
            }),
            "case={case_name}"
        );
        if let Err(err) = refused {
            let rendered = err.to_string();
            assert!(
                !rendered.contains("UNTRUSTED_FAMILY_TOKEN"),
                "case={case_name}"
            );
        }
    }
} // family_identifier_try_from_name_round_trips_and_rejects_unknown_spellings

/// Covers: XA-04@v3, BRANCH-DISPOSITION-ADMITS-TRIGGER-RECOVERY, BRANCH-DISPOSITION-REFUSES-TRIGGER-RECOVERY, BRANCH-DISPOSITION-FORBIDS-ALL-RECOVERY-REPLAYED, BRANCH-DISPOSITION-ALLOWS-RECOVERY-NON-REPLAYED
/// Contract: ValueRefusal and PreEffectFailure admit triggering-stage single-use recovery; SettledPostEffectFailure, AmbiguousInFlightFailure, and ReplayedFailure refuse it; ReplayedFailure alone forbids all single-use recovery.
/// Arrange: all five OrchestratorFailureDisposition variants paired with expected recovery-policy booleans.
/// Act: evaluate admits_triggering_stage_single_use_recovery and forbids_all_single_use_recovery on every disposition.
/// Assert: both predicates match the exact custody and replay recovery matrix for every variant.
#[test]
fn failure_disposition_recovery_predicates_match_custody_policy() {
    // Arrange
    let cases = [
        (OrchestratorFailureDisposition::ValueRefusal, true, false),
        (
            OrchestratorFailureDisposition::PreEffectFailure,
            true,
            false,
        ),
        (
            OrchestratorFailureDisposition::SettledPostEffectFailure,
            false,
            false,
        ),
        (
            OrchestratorFailureDisposition::AmbiguousInFlightFailure,
            false,
            false,
        ),
        (OrchestratorFailureDisposition::ReplayedFailure, false, true),
    ];

    // Act & Assert
    for (disposition, expected_trigger, expected_forbid_all) in cases {
        let admits_trigger = disposition.admits_triggering_stage_single_use_recovery();
        let forbids_all = disposition.forbids_all_single_use_recovery();
        assert_eq!(
            admits_trigger,
            expected_trigger,
            "disposition={}",
            disposition.name()
        );
        assert_eq!(
            forbids_all,
            expected_forbid_all,
            "disposition={}",
            disposition.name()
        );
    }
} // failure_disposition_recovery_predicates_match_custody_policy

/// Covers: IC-05@v3, SI-10@v2, BRANCH-STAGE-ID-EMPTY, BRANCH-STAGE-ID-EXCEEDS-MAX, BRANCH-STAGE-ID-INVALID-LEADING-BYTE, BRANCH-STAGE-ID-INVALID-SUBSEQUENT-BYTE, BRANCH-STAGE-ID-VALID, BRANCH-STAGE-ID-AS-STR, BRANCH-STAGE-ID-DISPLAY
/// Contract: StageId::try_new admits lowercase ASCII identifiers with digits, underscores, and hyphens within 1..=128 bytes, rejects empty, oversized, and disallowed bytes at the lowest offending index, and exposes exact as_str and Display output.
/// Arrange: valid boundary StageId inputs and invalid cases covering empty, oversized, leading byte, and subsequent byte violations.
/// Act: invoke StageId::try_new on each case and call as_str() and to_string() on admitted StageId values.
/// Assert: valid cases return Ok with matching as_str/Display, invalid cases return exact ErrorPrimitiveValidationError values, and default build_stage_id returns "stage_alpha".
#[test]
fn stage_id_admission_and_formatting_enforce_bounds_and_charset() {
    // Arrange
    let max_valid_raw = "a".repeat(MAX_STAGE_ID_BYTE_LENGTH);
    let oversized_raw = "a".repeat(MAX_STAGE_ID_BYTE_LENGTH.saturating_add(1));
    let valid_cases = [
        ("BRANCH-STAGE-ID-VALID: single_letter", "a".to_owned()),
        (
            "BRANCH-STAGE-ID-VALID: mixed_allowed",
            "stage_01-beta".to_owned(),
        ),
        ("BRANCH-STAGE-ID-VALID: max_boundary", max_valid_raw),
    ];
    let invalid_cases = [
        (
            "BRANCH-STAGE-ID-EMPTY: empty",
            String::new(),
            ErrorPrimitiveValidationError::EmptyStageId,
        ),
        (
            "BRANCH-STAGE-ID-EXCEEDS-MAX: exceeds_max",
            oversized_raw,
            ErrorPrimitiveValidationError::StageIdExceedsMaximum {
                actual_byte_length: MAX_STAGE_ID_BYTE_LENGTH.saturating_add(1),
                max_byte_length: MAX_STAGE_ID_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-STAGE-ID-INVALID-LEADING-BYTE: leading_digit",
            "0stage".to_owned(),
            ErrorPrimitiveValidationError::InvalidStageIdByte {
                byte_index: 0,
                byte: b'0',
            },
        ),
        (
            "BRANCH-STAGE-ID-INVALID-LEADING-BYTE: leading_uppercase",
            "Stage".to_owned(),
            ErrorPrimitiveValidationError::InvalidStageIdByte {
                byte_index: 0,
                byte: b'S',
            },
        ),
        (
            "BRANCH-STAGE-ID-INVALID-LEADING-BYTE: leading_underscore",
            "_stage".to_owned(),
            ErrorPrimitiveValidationError::InvalidStageIdByte {
                byte_index: 0,
                byte: b'_',
            },
        ),
        (
            "BRANCH-STAGE-ID-INVALID-SUBSEQUENT-BYTE: subsequent_uppercase",
            "stageA!".to_owned(),
            ErrorPrimitiveValidationError::InvalidStageIdByte {
                byte_index: 5,
                byte: b'A',
            },
        ),
        (
            "BRANCH-STAGE-ID-INVALID-SUBSEQUENT-BYTE: subsequent_dot",
            "stage.one".to_owned(),
            ErrorPrimitiveValidationError::InvalidStageIdByte {
                byte_index: 5,
                byte: b'.',
            },
        ),
    ];

    // Act & Assert
    for (case_name, raw) in valid_cases {
        let admitted = StageId::try_new(build_stage_id_constructor_params(
            StageIdConstructorParamsOverrides {
                raw: Some(raw.clone()),
            },
        ));
        assert_eq!(
            admitted.as_ref().map(StageId::as_str),
            Ok(raw.as_str()),
            "case={case_name}"
        );
        assert_eq!(
            admitted.as_ref().map(ToString::to_string),
            Ok(raw),
            "case={case_name}"
        );
    }
    for (case_name, raw, expected) in invalid_cases {
        let refused = StageId::try_new(build_stage_id_constructor_params(
            StageIdConstructorParamsOverrides { raw: Some(raw) },
        ));
        assert_eq!(refused, Err(expected), "case={case_name}");
    }
    let built = build_stage_id(Default::default());
    assert_eq!(built.as_str(), "stage_alpha");
} // stage_id_admission_and_formatting_enforce_bounds_and_charset

/// Covers: IC-05@v3, SI-10@v2, BRANCH-SLOT-NAME-EMPTY, BRANCH-SLOT-NAME-EXCEEDS-MAX, BRANCH-SLOT-NAME-INVALID-LEADING-BYTE, BRANCH-SLOT-NAME-INVALID-SUBSEQUENT-BYTE, BRANCH-SLOT-NAME-VALID, BRANCH-SLOT-NAME-AS-STR, BRANCH-SLOT-NAME-DISPLAY
/// Contract: SlotName::try_new admits lowercase ASCII snake-case identifiers within 1..=128 bytes (disallowing hyphens), rejects empty, oversized, and disallowed bytes at the lowest offending index, and exposes exact as_str and Display output.
/// Arrange: valid boundary SlotName inputs and invalid cases covering empty, oversized, leading byte, and subsequent hyphen/uppercase violations.
/// Act: invoke SlotName::try_new on each case and call as_str() and to_string() on admitted SlotName values.
/// Assert: valid cases return Ok with matching as_str/Display and invalid cases return exact ErrorPrimitiveValidationError values.
#[test]
fn slot_name_admission_and_formatting_enforce_bounds_and_charset() {
    // Arrange
    let max_valid_raw = "s".repeat(MAX_SLOT_NAME_BYTE_LENGTH);
    let oversized_raw = "s".repeat(MAX_SLOT_NAME_BYTE_LENGTH.saturating_add(1));
    let valid_cases = [
        ("BRANCH-SLOT-NAME-VALID: single_letter", "s".to_owned()),
        (
            "BRANCH-SLOT-NAME-VALID: snake_with_digits",
            "slot_02_receipt".to_owned(),
        ),
        ("BRANCH-SLOT-NAME-VALID: max_boundary", max_valid_raw),
    ];
    let invalid_cases = [
        (
            "BRANCH-SLOT-NAME-EMPTY: empty",
            String::new(),
            ErrorPrimitiveValidationError::EmptySlotName,
        ),
        (
            "BRANCH-SLOT-NAME-EXCEEDS-MAX: exceeds_max",
            oversized_raw,
            ErrorPrimitiveValidationError::SlotNameExceedsMaximum {
                actual_byte_length: MAX_SLOT_NAME_BYTE_LENGTH.saturating_add(1),
                max_byte_length: MAX_SLOT_NAME_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-SLOT-NAME-INVALID-LEADING-BYTE: leading_digit",
            "9slot".to_owned(),
            ErrorPrimitiveValidationError::InvalidSlotNameByte {
                byte_index: 0,
                byte: b'9',
            },
        ),
        (
            "BRANCH-SLOT-NAME-INVALID-LEADING-BYTE: leading_hyphen",
            "-slot".to_owned(),
            ErrorPrimitiveValidationError::InvalidSlotNameByte {
                byte_index: 0,
                byte: b'-',
            },
        ),
        (
            "BRANCH-SLOT-NAME-INVALID-SUBSEQUENT-BYTE: subsequent_hyphen",
            "slot-name".to_owned(),
            ErrorPrimitiveValidationError::InvalidSlotNameByte {
                byte_index: 4,
                byte: b'-',
            },
        ),
        (
            "BRANCH-SLOT-NAME-INVALID-SUBSEQUENT-BYTE: subsequent_uppercase",
            "slotName".to_owned(),
            ErrorPrimitiveValidationError::InvalidSlotNameByte {
                byte_index: 4,
                byte: b'N',
            },
        ),
    ];

    // Act & Assert
    for (case_name, raw) in valid_cases {
        let admitted = SlotName::try_new(build_slot_name_constructor_params(
            SlotNameConstructorParamsOverrides {
                raw: Some(raw.clone()),
            },
        ));
        assert_eq!(
            admitted.as_ref().map(SlotName::as_str),
            Ok(raw.as_str()),
            "case={case_name}"
        );
        assert_eq!(
            admitted.as_ref().map(ToString::to_string),
            Ok(raw),
            "case={case_name}"
        );
    }
    for (case_name, raw, expected) in invalid_cases {
        let refused = SlotName::try_new(build_slot_name_constructor_params(
            SlotNameConstructorParamsOverrides { raw: Some(raw) },
        ));
        assert_eq!(refused, Err(expected), "case={case_name}");
    }
} // slot_name_admission_and_formatting_enforce_bounds_and_charset

/// Covers: IC-05@v3, SI-10@v2, XA-04@v3, BRANCH-VALIDATION-ERROR-DISPLAY
/// Contract: every ErrorPrimitiveValidationError variant formats non-secret lengths, indices, bytes, scope names, and disposition names through Display and implements Send + Sync + 'static std::error::Error.
/// Arrange: all 21 ErrorPrimitiveValidationError variants.
/// Act: render each variant via Display and inspect source().
/// Assert: every variant produces non-empty secret-free text naming its structured numbers, scope kind, or disposition, with source() returning None.
#[test]
fn validation_error_display_covers_all_variants_secret_freely() {
    // Arrange
    assert_thread_safe_error::<ErrorPrimitiveValidationError>();
    let cases = [
        (ErrorPrimitiveValidationError::EmptyStageId, "empty"),
        (
            ErrorPrimitiveValidationError::StageIdExceedsMaximum {
                actual_byte_length: 129,
                max_byte_length: MAX_STAGE_ID_BYTE_LENGTH,
            },
            "129",
        ),
        (
            ErrorPrimitiveValidationError::InvalidStageIdByte {
                byte_index: 3,
                byte: b'!',
            },
            "0x21",
        ),
        (ErrorPrimitiveValidationError::EmptySlotName, "empty"),
        (
            ErrorPrimitiveValidationError::SlotNameExceedsMaximum {
                actual_byte_length: 130,
                max_byte_length: MAX_SLOT_NAME_BYTE_LENGTH,
            },
            "130",
        ),
        (
            ErrorPrimitiveValidationError::InvalidSlotNameByte {
                byte_index: 2,
                byte: b'-',
            },
            "0x2d",
        ),
        (
            ErrorPrimitiveValidationError::UnknownFamilySpelling {
                actual_byte_length: 17,
            },
            "17",
        ),
        (ErrorPrimitiveValidationError::ZeroMaxByteLength, "zero"),
        (
            ErrorPrimitiveValidationError::ActualByteLengthNotExceedingMaximum {
                actual_byte_length: 10,
                max_byte_length: 10,
            },
            "10",
        ),
        (
            ErrorPrimitiveValidationError::MemberSettingsSourceRequired,
            "member settings",
        ),
        (ErrorPrimitiveValidationError::EmptyCyclePath, "empty"),
        (
            ErrorPrimitiveValidationError::CyclePathExceedsMaximum {
                actual_length: 65,
                max_length: MAX_CYCLE_PATH_LENGTH,
            },
            "65",
        ),
        (
            ErrorPrimitiveValidationError::AcceptanceSourceRequired,
            "acceptance",
        ),
        (
            ErrorPrimitiveValidationError::InvalidRunIdempotencyScopeKind {
                actual_scope_kind: IdempotencyScopeKind::StageExecution,
            },
            "stage_execution",
        ),
        (
            ErrorPrimitiveValidationError::InvalidCompensationIdempotencyScopeKind {
                actual_scope_kind: IdempotencyScopeKind::SagaRun,
            },
            "saga_run",
        ),
        (
            ErrorPrimitiveValidationError::CompensationFailuresExceedMaximum {
                actual_count: 257,
                max_count: MAX_COMPENSATION_FAILURE_COUNT,
            },
            "257",
        ),
        (
            ErrorPrimitiveValidationError::RecoveredInputsExceedMaximum {
                actual_count: 257,
                max_count: MAX_RECOVERED_SINGLE_USE_INPUT_COUNT,
            },
            "257",
        ),
        (
            ErrorPrimitiveValidationError::ReplayedFailureForbidsRecoveredInputs,
            "replayed_failure",
        ),
        (
            ErrorPrimitiveValidationError::ObservedOutcomeRequiredForReplayedFailure,
            "replayed_failure",
        ),
        (
            ErrorPrimitiveValidationError::ObservedOutcomeForbiddenForDisposition {
                disposition: OrchestratorFailureDisposition::PreEffectFailure,
            },
            "pre_effect_failure",
        ),
        (
            ErrorPrimitiveValidationError::TriggeringStageRecoveryForbidden {
                disposition: OrchestratorFailureDisposition::SettledPostEffectFailure,
            },
            "settled_post_effect_failure",
        ),
    ];

    // Act & Assert
    for (variant, expected_fragment) in cases {
        let rendered = variant.to_string();
        assert!(
            rendered.contains(expected_fragment),
            "variant={variant:?}, rendered={rendered}"
        );
        assert!(variant.source().is_none(), "variant={variant:?}");
    }
} // validation_error_display_covers_all_variants_secret_freely
