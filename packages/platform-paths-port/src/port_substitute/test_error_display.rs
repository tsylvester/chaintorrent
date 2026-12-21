//! Unit tests covering canonical secret-free `Display` and exact `Error::source` chaining across all three error enums in [`super`].

use std::collections::BTreeMap;
use std::error::Error;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::acceptance::PlatformPathsCompositionRefusal;
use crate::call::PlatformPathsContractViolation;
use crate::declaration::{
    PathSyntaxKind, PlatformPathsIdentifier, PlatformPathsTransientFailureClass,
    PrincipalPermissionScope, StoreRootKind,
};
use crate::error::{
    PlatformPathsDisposition, PlatformPathsFailedCapability, PlatformPathsRecoveryAction,
};
use crate::port::PlatformPathsPortProductError;

use super::interface::{
    MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES, PlatformPathsOuterRefusalScenario,
    PlatformPathsPortContractStage, PlatformPathsPortContractViolation,
    PlatformPathsSubstituteDomain, PlatformPathsSubstituteError,
    PlatformPathsSubstituteMemberError,
};
use super::test_harness::assert_send_sync_static;

/// Covers: SI-03, SI-05, ST-02, BRANCH-SUBSTITUTE-ERRORS-DISPLAY-AND-SOURCE
/// Contract: every variant of PlatformPathsSubstituteMemberError, PlatformPathsSubstituteError, and PlatformPathsPortContractViolation formats non-empty canonical secret-free Display text, implements Send + Sync + 'static, and chains Error::source() on wrapped variants alone.
/// Arrange: representative instances of every variant across all three error enums.
/// Act: format Display and query Error::source() on each variant.
/// Assert: all three error types are Send + Sync + 'static, every Display string is non-empty and contains expected canonical identifier names without Debug delimiters, and Error::source() is Some on the four wrapped violation variants and None on every leaf variant.
#[test]
fn substitute_and_contract_errors_format_canonical_display_and_exact_error_source() {
    // Arrange
    let member_errors: [(PlatformPathsSubstituteMemberError, &str); 6] = [
        (
            PlatformPathsSubstituteMemberError::HostPlatformUnsupported {
                member: PlatformPathsIdentifier::Linux,
            },
            "linux",
        ),
        (
            PlatformPathsSubstituteMemberError::PrincipalProfileInaccessible {
                member: PlatformPathsIdentifier::Macos,
                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
            },
            "holder_user_exclusive",
        ),
        (
            PlatformPathsSubstituteMemberError::HostEnvironmentRootInvalid {
                member: PlatformPathsIdentifier::Windows,
                store_root: StoreRootKind::PlaintextCas,
            },
            "plaintext_cas",
        ),
        (
            PlatformPathsSubstituteMemberError::DiscoveryDeadlineElapsed {
                member: PlatformPathsIdentifier::Linux,
                deadline_millis: 2_500_u64,
            },
            "2500",
        ),
        (
            PlatformPathsSubstituteMemberError::OsDirectoryApiUnavailable {
                member: PlatformPathsIdentifier::Macos,
            },
            "macos",
        ),
        (
            PlatformPathsSubstituteMemberError::TransientDiscoveryExhausted {
                member: PlatformPathsIdentifier::Windows,
                failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
                attempts_made: 3_u8,
            },
            "os_environment_lookup_busy",
        ),
    ];

    let substitute_errors: [(PlatformPathsSubstituteError, &str); 5] = [
        (
            PlatformPathsSubstituteError::UnrecognizedIdentifierName {
                domain: PlatformPathsSubstituteDomain::OuterRefusalScenario,
            },
            "outer_refusal_scenario",
        ),
        (
            PlatformPathsSubstituteError::OutOfRangeWireCode {
                domain: PlatformPathsSubstituteDomain::PortContractStage,
                wire_code: 99_u8,
            },
            "port_contract_stage",
        ),
        (
            PlatformPathsSubstituteError::LayoutProfilePathSyntaxMismatch {
                declared_path_syntax: PathSyntaxKind::PosixAbsolute,
                profile_path_syntax: PathSyntaxKind::WindowsAbsolute,
            },
            "windows_absolute",
        ),
        (
            PlatformPathsSubstituteError::RepointedPathOverrideExceedsCeiling {
                store_root: StoreRootKind::Temporary,
                actual_bytes: 9_000_usize,
                max_bytes: MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES,
            },
            "temporary",
        ),
        (
            PlatformPathsSubstituteError::ZeroRetryBudgetForTransientRecoveryContract,
            "retry",
        ),
    ];

    let violations: [(PlatformPathsPortContractViolation, &str, bool); 18] = [
        (
            PlatformPathsPortContractViolation::MissingOuterRefusalFixture {
                missing_scenario: PlatformPathsOuterRefusalScenario::DiscoveryDeadlineElapsed,
            },
            "discovery_deadline_elapsed",
            false,
        ),
        (
            PlatformPathsPortContractViolation::MissingTransientRecoveryFixture,
            "transient_recovery_port",
            false,
        ),
        (
            PlatformPathsPortContractViolation::ProducerOrConsumerContract {
                stage: PlatformPathsPortContractStage::ProducerContract,
                violation: PlatformPathsContractViolation::EmptyDigestKey,
            },
            "producer_contract",
            true,
        ),
        (
            PlatformPathsPortContractViolation::UnexpectedAcceptanceFailure {
                stage: PlatformPathsPortContractStage::CrashRepetitionDeterminism,
                refusal: PlatformPathsCompositionRefusal::PlanPathSyntaxMismatch {
                    member: PlatformPathsIdentifier::Linux,
                    declared_path_syntax: PathSyntaxKind::PosixAbsolute,
                    planned_path_syntax: PathSyntaxKind::WindowsAbsolute,
                },
            },
            "crash_repetition_determinism",
            true,
        ),
        (
            PlatformPathsPortContractViolation::SampleGenerationFailed {
                stage: PlatformPathsPortContractStage::PrincipalAndScopeIsolation,
            },
            "principal_and_scope_isolation",
            false,
        ),
        (
            PlatformPathsPortContractViolation::AcceptedProbeCallRefused {
                stage: PlatformPathsPortContractStage::CrashRepetitionDeterminism,
                member: PlatformPathsIdentifier::Linux,
                disposition: PlatformPathsDisposition::PreEffectFailure,
            },
            "pre_effect_failure",
            false,
        ),
        (
            PlatformPathsPortContractViolation::ProbeReceiptOrDigestFailed {
                stage: PlatformPathsPortContractStage::PrincipalAndScopeIsolation,
                product_error: PlatformPathsPortProductError::EmptyProductEncoding,
            },
            "principal_and_scope_isolation",
            true,
        ),
        (
            PlatformPathsPortContractViolation::NonDeterministicRepeatDiscovery {
                member: PlatformPathsIdentifier::Macos,
            },
            "macos",
            false,
        ),
        (
            PlatformPathsPortContractViolation::CoincidingPathsAcrossDistinctPrincipals {
                member: PlatformPathsIdentifier::Windows,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                left_root: StoreRootKind::Config,
                right_root: StoreRootKind::PlaintextCas,
            },
            "protocol_bytes64",
            false,
        ),
        (
            PlatformPathsPortContractViolation::CoincidingPathsAcrossPermissionScopes {
                member: PlatformPathsIdentifier::Linux,
                left_root: StoreRootKind::JobStore,
                right_root: StoreRootKind::LogsAndMetrics,
            },
            "logs_and_metrics",
            false,
        ),
        (
            PlatformPathsPortContractViolation::OuterRefusalUnexpectedlySucceeded {
                scenario: PlatformPathsOuterRefusalScenario::HostPlatformUnsupported,
                member: PlatformPathsIdentifier::Linux,
            },
            "host_platform_unsupported",
            false,
        ),
        (
            PlatformPathsPortContractViolation::OuterRefusalDispositionMismatch {
                scenario: PlatformPathsOuterRefusalScenario::OsDirectoryApiUnavailable,
                expected_disposition: PlatformPathsDisposition::PreEffectFailure,
                actual_disposition: PlatformPathsDisposition::ValueRefusal,
            },
            "value_refusal",
            false,
        ),
        (
            PlatformPathsPortContractViolation::OuterRefusalMissingOpaqueMemberSource {
                scenario: PlatformPathsOuterRefusalScenario::PrincipalProfileInaccessible,
            },
            "principal_profile_inaccessible",
            false,
        ),
        (
            PlatformPathsPortContractViolation::OuterRefusalContextMismatch {
                scenario: PlatformPathsOuterRefusalScenario::HostEnvironmentRootInvalid,
                expected_capability: PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                actual_capability: PlatformPathsFailedCapability::HolderPrincipalScope,
                expected_action: PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
                actual_action: PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
            },
            "store_root_directory_layout",
            false,
        ),
        (
            PlatformPathsPortContractViolation::OuterRefusalMemberOrKeyAttributionMismatch {
                scenario: PlatformPathsOuterRefusalScenario::CoincidingOrMalformedHostRoots,
            },
            "coinciding_or_malformed_host_roots",
            false,
        ),
        (
            PlatformPathsPortContractViolation::OuterRefusalUnexpectedSingleUseRecovery {
                scenario: PlatformPathsOuterRefusalScenario::DiscoveryDeadlineElapsed,
                count: 2_usize,
            },
            "discovery_deadline_elapsed",
            false,
        ),
        (
            PlatformPathsPortContractViolation::TransientRecoveryRefused {
                member: PlatformPathsIdentifier::Windows,
                disposition: PlatformPathsDisposition::PreEffectFailure,
            },
            "pre_effect_failure",
            false,
        ),
        (
            PlatformPathsPortContractViolation::TransientRecoveryOutputInvalid {
                member: PlatformPathsIdentifier::Linux,
                product_error: PlatformPathsPortProductError::DiscoveredOutputFormsMismatch,
            },
            "linux",
            true,
        ),
    ];

    // Act
    let rendered_member: Vec<(String, &'static str, bool)> = member_errors
        .into_iter()
        .map(|(err, expected_token)| (err.to_string(), expected_token, err.source().is_some()))
        .collect();
    let rendered_substitute: Vec<(String, &'static str, bool)> = substitute_errors
        .into_iter()
        .map(|(err, expected_token)| (err.to_string(), expected_token, err.source().is_some()))
        .collect();
    let rendered_violations: Vec<(String, &'static str, bool, bool)> = violations
        .into_iter()
        .map(|(err, expected_token, expect_source)| {
            (
                err.to_string(),
                expected_token,
                err.source().is_some(),
                expect_source,
            )
        })
        .collect();

    // Assert
    assert_send_sync_static::<PlatformPathsSubstituteMemberError>();
    assert_send_sync_static::<PlatformPathsSubstituteError>();
    assert_send_sync_static::<PlatformPathsPortContractViolation>();
    for (rendered, expected_token, has_source) in rendered_member {
        assert!(!rendered.is_empty());
        assert!(!rendered.contains('{') && !rendered.contains('}'));
        assert!(rendered.contains(expected_token));
        assert!(!has_source);
    }
    for (rendered, expected_token, has_source) in rendered_substitute {
        assert!(!rendered.is_empty());
        assert!(!rendered.contains('{') && !rendered.contains('}'));
        assert!(rendered.contains(expected_token));
        assert!(!has_source);
    }
    let mut source_counts = BTreeMap::from([(false, 0_usize), (true, 0_usize)]);
    for (rendered, expected_token, has_source, expect_source) in rendered_violations {
        assert!(!rendered.is_empty());
        assert!(!rendered.contains('{') && !rendered.contains('}'));
        assert!(rendered.contains(expected_token));
        assert_eq!(has_source, expect_source);
        let entry = source_counts.entry(expect_source).or_insert(0_usize);
        *entry = entry.saturating_add(1_usize);
    }
    assert_eq!(source_counts.get(&true), Some(&4_usize));
    assert_eq!(source_counts.get(&false), Some(&14_usize));
} // substitute_and_contract_errors_format_canonical_display_and_exact_error_source
