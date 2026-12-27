//! Unit tests for closed-set diagnostic identifiers and [`InstallCoordinatorRefusal`] projections, dispositions, sources, and redacted `Display` output.

use std::collections::BTreeSet;

use install_stage_port::acceptance::InstallStageCompositionRefusal;
use install_stage_port::declaration::{
    InstallCheckpointKind, InstallControlSurface, InstallHealthState, InstallStageInnerFamilyKind,
    InstallStoreRootKind, OnboardingEntrySurface, RedirectScopeKind, UninstallPreservationPolicy,
};
use install_stage_port::error::InstallStageDisposition;

use crate::declaration::CoordinatorDeclarationError;

use super::{
    InstallCoordinatorFailureDomain, InstallCoordinatorRefusal, InstallCoordinatorRefusalKind,
};

/// Covers: XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: `InstallCoordinatorFailureDomain::ALL` and `InstallCoordinatorRefusalKind::ALL` are strictly ascending in derived `Ord` order and match `BTreeSet` iteration identically.
/// Arrange: reversed copies of `InstallCoordinatorFailureDomain::ALL` and `InstallCoordinatorRefusalKind::ALL`.
/// Act: check adjacent pairs in `ALL` and collect reversed slices into `BTreeSet`.
/// Assert: adjacent pairs are strictly ascending and `BTreeSet` iteration matches `ALL` verbatim for both enums.
#[test]
fn closed_set_identifiers_order_matches_all_and_btreeset() {
    // Arrange
    let domains_reversed: Vec<InstallCoordinatorFailureDomain> =
        InstallCoordinatorFailureDomain::ALL
            .iter()
            .copied()
            .rev()
            .collect();
    let kinds_reversed: Vec<InstallCoordinatorRefusalKind> = InstallCoordinatorRefusalKind::ALL
        .iter()
        .copied()
        .rev()
        .collect();

    // Act
    let domains_ascending = InstallCoordinatorFailureDomain::ALL
        .windows(2)
        .all(|pair| pair[0] < pair[1]);
    let kinds_ascending = InstallCoordinatorRefusalKind::ALL
        .windows(2)
        .all(|pair| pair[0] < pair[1]);
    let domains_set: Vec<InstallCoordinatorFailureDomain> = domains_reversed
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let kinds_set: Vec<InstallCoordinatorRefusalKind> = kinds_reversed
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert!(domains_ascending);
    assert!(kinds_ascending);
    assert_eq!(domains_set, InstallCoordinatorFailureDomain::ALL);
    assert_eq!(kinds_set, InstallCoordinatorRefusalKind::ALL);
} // closed_set_identifiers_order_matches_all_and_btreeset

/// Covers: XA-04, BRANCH-IDENTIFIER-SPELLING
/// Contract: every `InstallCoordinatorFailureDomain` and `InstallCoordinatorRefusalKind` variant maps to its distinct canonical snake-case `&'static str` spelling.
/// Arrange: `InstallCoordinatorFailureDomain::ALL` and `InstallCoordinatorRefusalKind::ALL`.
/// Act: collect `name()` across all variants of both enums and deduplicate into `BTreeSet`.
/// Assert: collected spellings match the declared canonical lists and have zero duplicates.
#[test]
fn closed_set_identifiers_have_distinct_canonical_spellings() {
    // Arrange
    let expected_domains = [
        "declaration_and_admission",
        "host_provisioning",
        "checkpoint_custody",
        "inner_family_call",
    ];
    let expected_kinds = [
        "declaration",
        "composition",
        "install_time_script_forbidden",
        "artifact_ceiling_exceeded",
        "store_root_non_coincidence_violated",
        "redirect_backup_missing",
        "health_not_ready",
        "checkpoint_sequence_violation",
        "cache_only_isolation_breach",
        "uninstall_removal_unconfirmed",
    ];

    // Act
    let domain_names: Vec<&'static str> = InstallCoordinatorFailureDomain::ALL
        .iter()
        .copied()
        .map(InstallCoordinatorFailureDomain::name)
        .collect();
    let kind_names: Vec<&'static str> = InstallCoordinatorRefusalKind::ALL
        .iter()
        .copied()
        .map(InstallCoordinatorRefusalKind::name)
        .collect();
    let unique_domains: BTreeSet<&'static str> = domain_names.iter().copied().collect();
    let unique_kinds: BTreeSet<&'static str> = kind_names.iter().copied().collect();

    // Assert
    assert_eq!(domain_names, expected_domains);
    assert_eq!(kind_names, expected_kinds);
    assert_eq!(
        unique_domains.len(),
        InstallCoordinatorFailureDomain::ALL.len()
    );
    assert_eq!(unique_kinds.len(), InstallCoordinatorRefusalKind::ALL.len());
} // closed_set_identifiers_have_distinct_canonical_spellings

/// Covers: SI-01, SI-02, SI-04, SI-05, SI-07, SI-08, SI-13, SI-14, SI-15, SI-16, SI-17, SI-18, SI-19, SI-20, IC-01, IC-02, IC-06, IC-07, IC-08, XA-04, BRANCH-REFUSAL-KIND-DOMAIN
/// Contract: every `InstallCoordinatorRefusalKind` maps to its owning `InstallCoordinatorFailureDomain` and never maps to `InnerFamilyCall`.
/// Arrange: all ten `InstallCoordinatorRefusalKind` variants paired with their declared owning `InstallCoordinatorFailureDomain`.
/// Act: evaluate `failure_domain()` on each variant.
/// Assert: every variant returns its exact expected domain and none returns `InnerFamilyCall`.
#[test]
fn refusal_kind_maps_to_expected_failure_domain() {
    // Arrange
    let cases = [
        (
            InstallCoordinatorRefusalKind::Declaration,
            InstallCoordinatorFailureDomain::DeclarationAndAdmission,
        ),
        (
            InstallCoordinatorRefusalKind::Composition,
            InstallCoordinatorFailureDomain::DeclarationAndAdmission,
        ),
        (
            InstallCoordinatorRefusalKind::InstallTimeScriptForbidden,
            InstallCoordinatorFailureDomain::DeclarationAndAdmission,
        ),
        (
            InstallCoordinatorRefusalKind::ArtifactCeilingExceeded,
            InstallCoordinatorFailureDomain::HostProvisioning,
        ),
        (
            InstallCoordinatorRefusalKind::StoreRootNonCoincidenceViolated,
            InstallCoordinatorFailureDomain::HostProvisioning,
        ),
        (
            InstallCoordinatorRefusalKind::RedirectBackupMissing,
            InstallCoordinatorFailureDomain::HostProvisioning,
        ),
        (
            InstallCoordinatorRefusalKind::HealthNotReady,
            InstallCoordinatorFailureDomain::HostProvisioning,
        ),
        (
            InstallCoordinatorRefusalKind::CheckpointSequenceViolation,
            InstallCoordinatorFailureDomain::CheckpointCustody,
        ),
        (
            InstallCoordinatorRefusalKind::CacheOnlyIsolationBreach,
            InstallCoordinatorFailureDomain::CheckpointCustody,
        ),
        (
            InstallCoordinatorRefusalKind::UninstallRemovalUnconfirmed,
            InstallCoordinatorFailureDomain::HostProvisioning,
        ),
    ];

    // Act
    let actual_domains: Vec<(
        InstallCoordinatorFailureDomain,
        InstallCoordinatorFailureDomain,
    )> = cases
        .into_iter()
        .map(|(kind, expected)| (kind.failure_domain(), expected))
        .collect();

    // Assert
    for (actual, expected_domain) in actual_domains {
        assert_eq!(actual, expected_domain);
        assert_ne!(actual, InstallCoordinatorFailureDomain::InnerFamilyCall);
    }
} // refusal_kind_maps_to_expected_failure_domain

/// Covers: SI-01, SI-02, SI-03, SI-04, SI-05, SI-06, SI-07, SI-08, SI-09, SI-10, SI-11, SI-12, SI-13, SI-14, SI-15, SI-16, SI-17, SI-18, SI-19, SI-20, IC-01, IC-02, IC-03, IC-04, IC-05, IC-06, IC-07, IC-08, XA-04, BRANCH-REFUSAL-PROJECTIONS, BRANCH-REFUSAL-DEFAULT-DISPOSITION-PRE-EFFECT, BRANCH-REFUSAL-DEFAULT-DISPOSITION-VALUE, BRANCH-REFUSAL-INNER-SOURCE-NESTED, BRANCH-REFUSAL-INNER-SOURCE-DIRECT, BRANCH-REFUSAL-DISPLAY-REDACTED
/// Contract: every `InstallCoordinatorRefusal` variant projects its exact kind, failure domain, default disposition (`PreEffectFailure` for `HealthNotReady` and `CheckpointSequenceViolation`; `ValueRefusal` for the remaining eight), nested vs. direct `inner_source`, and secret-free `Display` text.
/// Arrange: sample values covering all ten `InstallCoordinatorRefusal` variants including both `Some` and `None` optional fields.
/// Act: evaluate `kind()`, `failure_domain()`, `default_disposition()`, `inner_source()`, and `Display::fmt` across every sample.
/// Assert: all projections, source presence flags, and canonical identifier tokens in `Display` match the contract.
#[test]
fn refusal_variants_project_kind_domain_disposition_source_and_display() {
    // Arrange
    let cases: Vec<(
        InstallCoordinatorRefusal,
        InstallCoordinatorRefusalKind,
        InstallStageDisposition,
        bool,
        &[&str],
    )> = vec![
        (
            InstallCoordinatorRefusal::Declaration(Box::new(
                CoordinatorDeclarationError::CacheOnlyForbidsOnboardingSecret,
            )),
            InstallCoordinatorRefusalKind::Declaration,
            InstallStageDisposition::ValueRefusal,
            true,
            &["declaration", "cache_only"],
        ),
        (
            InstallCoordinatorRefusal::Composition(Box::new(
                InstallStageCompositionRefusal::IpcEndpointCoincidesWithStoreRoot,
            )),
            InstallCoordinatorRefusalKind::Composition,
            InstallStageDisposition::ValueRefusal,
            true,
            &["composition"],
        ),
        (
            InstallCoordinatorRefusal::InstallTimeScriptForbidden {
                entry_surface: OnboardingEntrySurface::NpmBootstrap,
            },
            InstallCoordinatorRefusalKind::InstallTimeScriptForbidden,
            InstallStageDisposition::ValueRefusal,
            false,
            &["install_time_script_forbidden", "npm_bootstrap"],
        ),
        (
            InstallCoordinatorRefusal::ArtifactCeilingExceeded {
                actual_bytes: 512_000_000_u64,
                max_bytes: 256_000_000_u64,
            },
            InstallCoordinatorRefusalKind::ArtifactCeilingExceeded,
            InstallStageDisposition::ValueRefusal,
            false,
            &["artifact_ceiling_exceeded", "512000000", "256000000"],
        ),
        (
            InstallCoordinatorRefusal::StoreRootNonCoincidenceViolated {
                first_root: InstallStoreRootKind::Configuration,
                second_root: Some(InstallStoreRootKind::PlaintextCas),
            },
            InstallCoordinatorRefusalKind::StoreRootNonCoincidenceViolated,
            InstallStageDisposition::ValueRefusal,
            false,
            &[
                "store_root_non_coincidence_violated",
                "configuration",
                "plaintext_cas",
            ],
        ),
        (
            InstallCoordinatorRefusal::StoreRootNonCoincidenceViolated {
                first_root: InstallStoreRootKind::DurableJob,
                second_root: None,
            },
            InstallCoordinatorRefusalKind::StoreRootNonCoincidenceViolated,
            InstallStageDisposition::ValueRefusal,
            false,
            &[
                "store_root_non_coincidence_violated",
                "durable_job",
                "ipc_endpoint",
            ],
        ),
        (
            InstallCoordinatorRefusal::RedirectBackupMissing {
                scope: RedirectScopeKind::User,
            },
            InstallCoordinatorRefusalKind::RedirectBackupMissing,
            InstallStageDisposition::ValueRefusal,
            false,
            &["redirect_backup_missing", "user"],
        ),
        (
            InstallCoordinatorRefusal::HealthNotReady {
                observed_state: InstallHealthState::Degraded,
                control_surface: InstallControlSurface::DesktopTauri,
            },
            InstallCoordinatorRefusalKind::HealthNotReady,
            InstallStageDisposition::PreEffectFailure,
            false,
            &["health_not_ready", "degraded", "desktop_tauri"],
        ),
        (
            InstallCoordinatorRefusal::CheckpointSequenceViolation {
                expected_checkpoint: InstallCheckpointKind::ServiceRegistered,
                observed_checkpoint: Some(InstallCheckpointKind::PlatformDetected),
            },
            InstallCoordinatorRefusalKind::CheckpointSequenceViolation,
            InstallStageDisposition::PreEffectFailure,
            false,
            &[
                "checkpoint_sequence_violation",
                "service_registered",
                "platform_detected",
            ],
        ),
        (
            InstallCoordinatorRefusal::CheckpointSequenceViolation {
                expected_checkpoint: InstallCheckpointKind::PlatformDetected,
                observed_checkpoint: None,
            },
            InstallCoordinatorRefusalKind::CheckpointSequenceViolation,
            InstallStageDisposition::PreEffectFailure,
            false,
            &["checkpoint_sequence_violation", "platform_detected", "none"],
        ),
        (
            InstallCoordinatorRefusal::CacheOnlyIsolationBreach {
                attempted_family: InstallStageInnerFamilyKind::Custody,
            },
            InstallCoordinatorRefusalKind::CacheOnlyIsolationBreach,
            InstallStageDisposition::ValueRefusal,
            false,
            &["cache_only_isolation_breach", "custody"],
        ),
        (
            InstallCoordinatorRefusal::UninstallRemovalUnconfirmed {
                policy: UninstallPreservationPolicy::ExplicitRemoveAllUserState,
            },
            InstallCoordinatorRefusalKind::UninstallRemovalUnconfirmed,
            InstallStageDisposition::ValueRefusal,
            false,
            &[
                "uninstall_removal_unconfirmed",
                "explicit_remove_all_user_state",
            ],
        ),
    ];

    // Act
    let observed: Vec<_> = cases
        .into_iter()
        .map(
            |(refusal, expected_kind, expected_disp, expects_source, expected_tokens)| {
                let kind = refusal.kind();
                let domain = refusal.failure_domain();
                let disposition = refusal.default_disposition();
                let source_is_some = refusal.inner_source().is_some();
                let rendered = refusal.to_string();
                (
                    kind,
                    domain,
                    disposition,
                    source_is_some,
                    rendered,
                    expected_kind,
                    expected_disp,
                    expects_source,
                    expected_tokens,
                )
            },
        )
        .collect();

    // Assert
    for (
        kind,
        domain,
        disposition,
        source_is_some,
        rendered,
        expected_kind,
        expected_disp,
        expects_source,
        expected_tokens,
    ) in observed
    {
        assert_eq!(kind, expected_kind);
        assert_eq!(domain, expected_kind.failure_domain());
        assert_eq!(disposition, expected_disp);
        assert_eq!(source_is_some, expects_source);
        for token in expected_tokens {
            assert!(
                rendered.contains(token),
                "expected '{token}' in rendered refusal: {rendered}"
            );
        }
    }
} // refusal_variants_project_kind_domain_disposition_source_and_display
