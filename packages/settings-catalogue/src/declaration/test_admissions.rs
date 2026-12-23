//! Unit tests covering boundary text and wire-code admissions for all 21 unit closed sets and `SettingsDeclarationError` formatting/source behavior in [`super`].

use std::error::Error;

use super::{
    BandwidthLimitMode, ChainNetworkProfileIdentifier, ConsentItemIdentifier,
    ConsentTraceOperationKind, ForbiddenSettingKind, IdleCpuLimitMode,
    InstrumentationLevelIdentifier, LogLevelIdentifier, ProtocolFixedFieldKind,
    SettingApplyModeIdentifier, SettingCategoryIdentifier, SettingExposureIdentifier,
    SettingIdentifier, SettingScopeIdentifier, SettingValueDomainKind, SettingsBoundFieldKind,
    SettingsDeclarationDomain, SettingsDeclarationError, SettingsDocumentVersion,
    SettingsSurfaceIdentifier, ShippedDefaultKind, TraceExportTargetIdentifier,
};

fn assert_roundtrip_and_refusals<T>(
    label: &str,
    domain: SettingsDeclarationDomain,
    all: &[T],
    name_fn: fn(T) -> &'static str,
    wire_fn: fn(T) -> u8,
    from_name_fn: fn(&str) -> Result<T, SettingsDeclarationError>,
    from_wire_fn: fn(u8) -> Result<T, SettingsDeclarationError>,
) where
    T: Copy
        + Eq
        + std::fmt::Debug
        + for<'a> TryFrom<&'a str, Error = SettingsDeclarationError>
        + TryFrom<u8, Error = SettingsDeclarationError>,
{
    for &member in all {
        let name = name_fn(member);
        let code = wire_fn(member);
        assert_eq!(
            from_name_fn(name),
            Ok(member),
            "{label}: try_from_name must admit {name}"
        );
        assert_eq!(
            T::try_from(name),
            Ok(member),
            "{label}: TryFrom<&str> must delegate to try_from_name for {name}"
        );
        assert_eq!(
            from_wire_fn(code),
            Ok(member),
            "{label}: try_from_wire_code must admit {code}"
        );
        assert_eq!(
            T::try_from(code),
            Ok(member),
            "{label}: TryFrom<u8> must delegate to try_from_wire_code for {code}"
        );
    }

    let first_upper = name_fn(all[0]).to_ascii_uppercase();
    let padded = format!(" {} ", name_fn(all[0]));
    for bad_name in ["", "unknown_token", first_upper.as_str(), padded.as_str()] {
        assert_eq!(
            from_name_fn(bad_name),
            Err(SettingsDeclarationError::UnknownIdentifierName { domain }),
            "{label}: try_from_name must refuse {bad_name:?}"
        );
        assert_eq!(
            T::try_from(bad_name),
            Err(SettingsDeclarationError::UnknownIdentifierName { domain }),
            "{label}: TryFrom<&str> must refuse {bad_name:?}"
        );
    }

    let above_max =
        u8::try_from(all.len().saturating_add(1)).expect("max wire code + 1 fits in u8");
    for bad_code in [0_u8, above_max, u8::MAX] {
        assert_eq!(
            from_wire_fn(bad_code),
            Err(SettingsDeclarationError::UnknownWireCode {
                domain,
                wire_code: bad_code,
            }),
            "{label}: try_from_wire_code must refuse {bad_code}"
        );
        assert_eq!(
            T::try_from(bad_code),
            Err(SettingsDeclarationError::UnknownWireCode {
                domain,
                wire_code: bad_code,
            }),
            "{label}: TryFrom<u8> must refuse {bad_code}"
        );
    }
}

/// Covers: ST-01, ST-02, ST-07, SI-19, SI-20, IC-04, RO-07, PCN-CACHE-ONLY-MODE, BRANCH-TRY-FROM-NAME-VALID, BRANCH-TRY-FROM-NAME-UNKNOWN, BRANCH-TRY-FROM-WIRE-CODE-VALID, BRANCH-TRY-FROM-WIRE-CODE-UNKNOWN
/// Contract: every unit closed-set identifier admits its exact canonical spellings and 1_u8..=N_u8 wire codes via try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>, and refuses unknown/uppercase/padded/empty spellings and 0_u8/out-of-range wire codes with the domain's exact SettingsDeclarationError variant.
/// Arrange: all 21 unit closed-set identifiers, their canonical spellings and wire codes, plus invalid spellings ("", "unknown_token", uppercase, whitespace-padded) and invalid wire codes (0_u8, N+1, 255_u8).
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across valid and invalid inputs for all 21 domains.
/// Assert: every valid spelling and wire code round-trips to its exact variant and every invalid spelling or wire code returns the exact whole SettingsDeclarationError variant carrying the matching SettingsDeclarationDomain.
#[test]
fn all_closed_set_identifiers_roundtrip_and_fail_closed_on_unknown_inputs() {
    // Arrange
    let domains = SettingsDeclarationDomain::ALL;

    // Act
    let domain_count = domains.len();

    // Assert
    assert_eq!(domain_count, 21);
    assert_roundtrip_and_refusals(
        "SettingsDeclarationDomain",
        SettingsDeclarationDomain::Domain,
        &SettingsDeclarationDomain::ALL,
        SettingsDeclarationDomain::name,
        SettingsDeclarationDomain::wire_code,
        SettingsDeclarationDomain::try_from_name,
        SettingsDeclarationDomain::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "SettingIdentifier",
        SettingsDeclarationDomain::Setting,
        &SettingIdentifier::ALL,
        SettingIdentifier::name,
        SettingIdentifier::wire_code,
        SettingIdentifier::try_from_name,
        SettingIdentifier::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "SettingCategoryIdentifier",
        SettingsDeclarationDomain::Category,
        &SettingCategoryIdentifier::ALL,
        SettingCategoryIdentifier::name,
        SettingCategoryIdentifier::wire_code,
        SettingCategoryIdentifier::try_from_name,
        SettingCategoryIdentifier::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "SettingScopeIdentifier",
        SettingsDeclarationDomain::Scope,
        &SettingScopeIdentifier::ALL,
        SettingScopeIdentifier::name,
        SettingScopeIdentifier::wire_code,
        SettingScopeIdentifier::try_from_name,
        SettingScopeIdentifier::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "SettingApplyModeIdentifier",
        SettingsDeclarationDomain::ApplyMode,
        &SettingApplyModeIdentifier::ALL,
        SettingApplyModeIdentifier::name,
        SettingApplyModeIdentifier::wire_code,
        SettingApplyModeIdentifier::try_from_name,
        SettingApplyModeIdentifier::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "SettingExposureIdentifier",
        SettingsDeclarationDomain::Exposure,
        &SettingExposureIdentifier::ALL,
        SettingExposureIdentifier::name,
        SettingExposureIdentifier::wire_code,
        SettingExposureIdentifier::try_from_name,
        SettingExposureIdentifier::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "SettingsSurfaceIdentifier",
        SettingsDeclarationDomain::Surface,
        &SettingsSurfaceIdentifier::ALL,
        SettingsSurfaceIdentifier::name,
        SettingsSurfaceIdentifier::wire_code,
        SettingsSurfaceIdentifier::try_from_name,
        SettingsSurfaceIdentifier::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "ChainNetworkProfileIdentifier",
        SettingsDeclarationDomain::NetworkProfile,
        &ChainNetworkProfileIdentifier::ALL,
        ChainNetworkProfileIdentifier::name,
        ChainNetworkProfileIdentifier::wire_code,
        ChainNetworkProfileIdentifier::try_from_name,
        ChainNetworkProfileIdentifier::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "InstrumentationLevelIdentifier",
        SettingsDeclarationDomain::InstrumentationLevel,
        &InstrumentationLevelIdentifier::ALL,
        InstrumentationLevelIdentifier::name,
        InstrumentationLevelIdentifier::wire_code,
        InstrumentationLevelIdentifier::try_from_name,
        InstrumentationLevelIdentifier::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "TraceExportTargetIdentifier",
        SettingsDeclarationDomain::TraceExportTarget,
        &TraceExportTargetIdentifier::ALL,
        TraceExportTargetIdentifier::name,
        TraceExportTargetIdentifier::wire_code,
        TraceExportTargetIdentifier::try_from_name,
        TraceExportTargetIdentifier::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "LogLevelIdentifier",
        SettingsDeclarationDomain::LogLevel,
        &LogLevelIdentifier::ALL,
        LogLevelIdentifier::name,
        LogLevelIdentifier::wire_code,
        LogLevelIdentifier::try_from_name,
        LogLevelIdentifier::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "ConsentItemIdentifier",
        SettingsDeclarationDomain::ConsentItem,
        &ConsentItemIdentifier::ALL,
        ConsentItemIdentifier::name,
        ConsentItemIdentifier::wire_code,
        ConsentItemIdentifier::try_from_name,
        ConsentItemIdentifier::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "ConsentTraceOperationKind",
        SettingsDeclarationDomain::ConsentTraceOperation,
        &ConsentTraceOperationKind::ALL,
        ConsentTraceOperationKind::name,
        ConsentTraceOperationKind::wire_code,
        ConsentTraceOperationKind::try_from_name,
        ConsentTraceOperationKind::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "ForbiddenSettingKind",
        SettingsDeclarationDomain::ForbiddenSetting,
        &ForbiddenSettingKind::ALL,
        ForbiddenSettingKind::name,
        ForbiddenSettingKind::wire_code,
        ForbiddenSettingKind::try_from_name,
        ForbiddenSettingKind::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "ProtocolFixedFieldKind",
        SettingsDeclarationDomain::ProtocolFixedField,
        &ProtocolFixedFieldKind::ALL,
        ProtocolFixedFieldKind::name,
        ProtocolFixedFieldKind::wire_code,
        ProtocolFixedFieldKind::try_from_name,
        ProtocolFixedFieldKind::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "SettingsDocumentVersion",
        SettingsDeclarationDomain::DocumentVersion,
        &SettingsDocumentVersion::ALL,
        SettingsDocumentVersion::name,
        SettingsDocumentVersion::wire_code,
        SettingsDocumentVersion::try_from_name,
        SettingsDocumentVersion::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "BandwidthLimitMode",
        SettingsDeclarationDomain::BandwidthLimitMode,
        &BandwidthLimitMode::ALL,
        BandwidthLimitMode::name,
        BandwidthLimitMode::wire_code,
        BandwidthLimitMode::try_from_name,
        BandwidthLimitMode::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "IdleCpuLimitMode",
        SettingsDeclarationDomain::IdleCpuLimitMode,
        &IdleCpuLimitMode::ALL,
        IdleCpuLimitMode::name,
        IdleCpuLimitMode::wire_code,
        IdleCpuLimitMode::try_from_name,
        IdleCpuLimitMode::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "SettingsBoundFieldKind",
        SettingsDeclarationDomain::BoundField,
        &SettingsBoundFieldKind::ALL,
        SettingsBoundFieldKind::name,
        SettingsBoundFieldKind::wire_code,
        SettingsBoundFieldKind::try_from_name,
        SettingsBoundFieldKind::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "SettingValueDomainKind",
        SettingsDeclarationDomain::ValueDomain,
        &SettingValueDomainKind::ALL,
        SettingValueDomainKind::name,
        SettingValueDomainKind::wire_code,
        SettingValueDomainKind::try_from_name,
        SettingValueDomainKind::try_from_wire_code,
    );
    assert_roundtrip_and_refusals(
        "ShippedDefaultKind",
        SettingsDeclarationDomain::ShippedDefault,
        &ShippedDefaultKind::ALL,
        ShippedDefaultKind::name,
        ShippedDefaultKind::wire_code,
        ShippedDefaultKind::try_from_name,
        ShippedDefaultKind::try_from_wire_code,
    );
} // all_closed_set_identifiers_roundtrip_and_fail_closed_on_unknown_inputs

/// Covers: ST-01, RO-07, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE
/// Contract: every SettingsDeclarationError variant formats a non-empty secret-free Display message carrying its domain or field name and bounded numeric context, returns None from std::error::Error::source, and satisfies Send + Sync + 'static.
/// Arrange: one representative value of every SettingsDeclarationError variant.
/// Act: format each variant via Display, inspect Error::source(), and check Send + Sync + 'static trait bounds.
/// Assert: each variant produces a non-empty Display string containing its expected domain/field token and numeric bounds and returns None from Error::source().
#[test]
fn settings_declaration_error_display_and_source_are_secret_free_and_leaf() {
    // Arrange
    fn assert_send_sync_static<T: Error + Send + Sync + 'static>() {}
    let cases: [(&str, SettingsDeclarationError, &[&str]); 9] = [
        (
            "unknown_name",
            SettingsDeclarationError::UnknownIdentifierName {
                domain: SettingsDeclarationDomain::Setting,
            },
            &["setting"],
        ),
        (
            "unknown_wire_code",
            SettingsDeclarationError::UnknownWireCode {
                domain: SettingsDeclarationDomain::ConsentItem,
                wire_code: 0,
            },
            &["consent_item", "0"],
        ),
        (
            "bound_below_minimum",
            SettingsDeclarationError::BoundBelowMinimum {
                field: SettingsBoundFieldKind::BandwidthBytesPerSecond,
                actual: 512,
                min_allowed: 1_024,
            },
            &["bandwidth_bytes_per_second", "512", "1024"],
        ),
        (
            "bound_exceeds_maximum",
            SettingsDeclarationError::BoundExceedsMaximum {
                field: SettingsBoundFieldKind::IdleCpuPercent,
                actual: 101,
                max_allowed: 100,
            },
            &["idle_cpu_percent", "101", "100"],
        ),
        (
            "schedule_invalid_order",
            SettingsDeclarationError::ScheduleWindowInvalidOrder {
                start_minute_of_day: 600,
                end_minute_of_day: 540,
            },
            &["600", "540"],
        ),
        (
            "schedule_exceeds_day",
            SettingsDeclarationError::ScheduleWindowExceedsDay {
                end_minute_of_day: 1_500,
                max_minutes: 1_440,
            },
            &["1500", "1440"],
        ),
        (
            "hedged_delay_exceeds_deadline",
            SettingsDeclarationError::HedgedDelayExceedsSourceDeadline {
                stage_delay_millis: 2_000,
                source_deadline_millis: 1_000,
            },
            &["2000", "1000"],
        ),
        (
            "swarm_exceeds_global",
            SettingsDeclarationError::SwarmPeerLimitExceedsGlobalLimit {
                max_peers_per_swarm: 64,
                max_global_peers: 32,
            },
            &["64", "32"],
        ),
        (
            "retry_backoff_exceeds_deadline",
            SettingsDeclarationError::RetryBackoffExceedsAdapterDeadline {
                retry_base_backoff_millis: 5_000,
                adapter_deadline_millis: 1_000,
            },
            &["5000", "1000"],
        ),
    ];

    // Act
    assert_send_sync_static::<SettingsDeclarationError>();
    let rendered: Vec<(&str, String, bool)> = cases
        .iter()
        .map(|(label, err, _)| (*label, err.to_string(), err.source().is_none()))
        .collect();

    // Assert
    for ((label, _, expected_tokens), (_, message, source_is_none)) in
        cases.iter().zip(rendered.iter())
    {
        assert!(
            !message.is_empty(),
            "{label}: Display message must be non-empty"
        );
        for expected_token in *expected_tokens {
            assert!(
                message.contains(expected_token),
                "{label}: Display message {message:?} must contain {expected_token:?}"
            );
        }
        assert!(
            *source_is_none,
            "{label}: leaf error must return None from Error::source"
        );
    }
} // settings_declaration_error_display_and_source_are_secret_free_and_leaf
