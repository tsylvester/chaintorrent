//! Unit tests covering predicates and upstream projections on `SettingApplyModeIdentifier`, `SettingExposureIdentifier`, `ChainNetworkProfileIdentifier`, `TraceExportTargetIdentifier`, and `ConsentItemIdentifier` in [`super`].

use chain_port::ledger_views::ChainIdentifier;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use super::{
    ChainNetworkProfileIdentifier, ConsentItemIdentifier, SettingApplyModeIdentifier,
    SettingExposureIdentifier, SettingIdentifier, TraceExportTargetIdentifier,
};

/// Covers: ST-01, ST-02, BRANCH-APPLY-MODE-REQUIRES-RESTART-TRUE, BRANCH-APPLY-MODE-REQUIRES-RESTART-FALSE, BRANCH-APPLY-MODE-REQUIRES-MIGRATION-TRUE, BRANCH-APPLY-MODE-REQUIRES-MIGRATION-FALSE, BRANCH-APPLY-MODE-MUTABLE-TRUE, BRANCH-APPLY-MODE-MUTABLE-FALSE
/// Contract: SettingApplyModeIdentifier predicates accurately classify daemon restart requirements (MigrationJobWithRestart, Restart), migration job requirements (MigrationJob, MigrationJobWithRestart), and mutability (all five mutable modes vs InformationalOnly and ReservedUnavailable).
/// Arrange: table of all seven SettingApplyModeIdentifier variants paired with expected (requires_daemon_restart, requires_migration_job, is_mutable) flags.
/// Act: invoke requires_daemon_restart(), requires_migration_job(), and is_mutable() on every variant.
/// Assert: every variant matches its exact boolean tuple.
#[test]
fn apply_mode_predicates_classify_restart_migration_and_mutability() {
    // Arrange
    let cases = [
        (SettingApplyModeIdentifier::Live, false, false, true),
        (SettingApplyModeIdentifier::NextJob, false, false, true),
        (SettingApplyModeIdentifier::MigrationJob, false, true, true),
        (
            SettingApplyModeIdentifier::MigrationJobWithRestart,
            true,
            true,
            true,
        ),
        (SettingApplyModeIdentifier::Restart, true, false, true),
        (
            SettingApplyModeIdentifier::InformationalOnly,
            false,
            false,
            false,
        ),
        (
            SettingApplyModeIdentifier::ReservedUnavailable,
            false,
            false,
            false,
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|&(mode, _, _, _)| {
            (
                mode.requires_daemon_restart(),
                mode.requires_migration_job(),
                mode.is_mutable(),
            )
        })
        .collect();

    // Assert
    assert_eq!(cases.len(), SettingApplyModeIdentifier::ALL.len());
    for (
        (mode, expected_restart, expected_migration, expected_mutable),
        (actual_restart, actual_migration, actual_mutable),
    ) in cases.into_iter().zip(actual)
    {
        assert_eq!(
            actual_restart,
            expected_restart,
            "{}: requires_daemon_restart mismatch",
            mode.name()
        );
        assert_eq!(
            actual_migration,
            expected_migration,
            "{}: requires_migration_job mismatch",
            mode.name()
        );
        assert_eq!(
            actual_mutable,
            expected_mutable,
            "{}: is_mutable mismatch",
            mode.name()
        );
    }
} // apply_mode_predicates_classify_restart_migration_and_mutability

/// Covers: ST-01, ST-07, SI-19, SI-20, BRANCH-EXPOSURE-EDITABLE-TRUE, BRANCH-EXPOSURE-EDITABLE-FALSE, BRANCH-EXPOSURE-SHOWN-AT-INSTALL-TRUE, BRANCH-EXPOSURE-SHOWN-AT-INSTALL-FALSE
/// Contract: SettingExposureIdentifier::is_editable_in_mvp returns false solely on ConsentTraceOnlyNotEditable, and shown_at_install returns true solely on InstallAndSettings.
/// Arrange: table of all six SettingExposureIdentifier variants paired with expected (is_editable_in_mvp, shown_at_install) flags.
/// Act: invoke is_editable_in_mvp() and shown_at_install() on every variant.
/// Assert: every variant matches its exact boolean flags.
#[test]
fn exposure_predicates_classify_mvp_editability_and_install_visibility() {
    // Arrange
    let cases = [
        (SettingExposureIdentifier::InstallAndSettings, true, true),
        (SettingExposureIdentifier::DefaultSurface, true, false),
        (SettingExposureIdentifier::AdvancedSection, true, false),
        (SettingExposureIdentifier::RootDeviceOnly, true, false),
        (SettingExposureIdentifier::MechanismOnly, true, false),
        (
            SettingExposureIdentifier::ConsentTraceOnlyNotEditable,
            false,
            false,
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|&(exposure, _, _)| (exposure.is_editable_in_mvp(), exposure.shown_at_install()))
        .collect();

    // Assert
    assert_eq!(cases.len(), SettingExposureIdentifier::ALL.len());
    for ((exposure, expected_editable, expected_install), (actual_editable, actual_install)) in
        cases.into_iter().zip(actual)
    {
        assert_eq!(
            actual_editable,
            expected_editable,
            "{}: is_editable_in_mvp mismatch",
            exposure.name()
        );
        assert_eq!(
            actual_install,
            expected_install,
            "{}: shown_at_install mismatch",
            exposure.name()
        );
    }
} // exposure_predicates_classify_mvp_editability_and_install_visibility

/// Covers: ST-01, ST-07, BRANCH-NETWORK-PROFILE-BASE, BRANCH-NETWORK-PROFILE-CHAIN-PQ, BRANCH-NETWORK-PROFILE-UPSTREAM-PROJECTIONS, BRANCH-NETWORK-PROFILE-LOCAL-DEV-TRUE, BRANCH-NETWORK-PROFILE-LOCAL-DEV-FALSE
/// Contract: ChainNetworkProfileIdentifier projects Stage-1 Base profiles onto ChainIdentifier::Base / Eip155 / Evm / EvmBytes20 and Stage-2 Chain_PQ profiles onto ChainIdentifier::ChainPq / ChainPq / ChainPq / ProtocolBytes64, marking LocalAnvil and LocalChainPqDevnet as local dev profiles.
/// Arrange: table of all six ChainNetworkProfileIdentifier variants paired with expected upstream projections and local-dev flag.
/// Act: invoke chain_identifier(), caip2_namespace(), suite_chain_forms(), principal_form(), and is_local_dev_profile() on each variant.
/// Assert: every variant produces the exact expected upstream identifiers and local-dev flag.
#[test]
fn network_profile_projects_onto_upstream_chain_and_protocol_identifiers() {
    // Arrange
    let cases = [
        (
            ChainNetworkProfileIdentifier::BaseMainnet,
            ChainIdentifier::Base,
            Caip2ChainNamespace::Eip155,
            SuiteChainFormsIdentifier::Evm,
            PrincipalIdFormDescriptor::EvmBytes20,
            false,
        ),
        (
            ChainNetworkProfileIdentifier::BaseSepolia,
            ChainIdentifier::Base,
            Caip2ChainNamespace::Eip155,
            SuiteChainFormsIdentifier::Evm,
            PrincipalIdFormDescriptor::EvmBytes20,
            false,
        ),
        (
            ChainNetworkProfileIdentifier::LocalAnvil,
            ChainIdentifier::Base,
            Caip2ChainNamespace::Eip155,
            SuiteChainFormsIdentifier::Evm,
            PrincipalIdFormDescriptor::EvmBytes20,
            true,
        ),
        (
            ChainNetworkProfileIdentifier::ChainPqMainnet,
            ChainIdentifier::ChainPq,
            Caip2ChainNamespace::ChainPq,
            SuiteChainFormsIdentifier::ChainPq,
            PrincipalIdFormDescriptor::ProtocolBytes64,
            false,
        ),
        (
            ChainNetworkProfileIdentifier::ChainPqTestnet,
            ChainIdentifier::ChainPq,
            Caip2ChainNamespace::ChainPq,
            SuiteChainFormsIdentifier::ChainPq,
            PrincipalIdFormDescriptor::ProtocolBytes64,
            false,
        ),
        (
            ChainNetworkProfileIdentifier::LocalChainPqDevnet,
            ChainIdentifier::ChainPq,
            Caip2ChainNamespace::ChainPq,
            SuiteChainFormsIdentifier::ChainPq,
            PrincipalIdFormDescriptor::ProtocolBytes64,
            true,
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|&(profile, _, _, _, _, _)| {
            (
                profile.chain_identifier(),
                profile.caip2_namespace(),
                profile.suite_chain_forms(),
                profile.principal_form(),
                profile.is_local_dev_profile(),
            )
        })
        .collect();

    // Assert
    assert_eq!(cases.len(), ChainNetworkProfileIdentifier::ALL.len());
    for (
        (profile, chain, namespace, suite_forms, principal, local_dev),
        (actual_chain, actual_namespace, actual_suite_forms, actual_principal, actual_local_dev),
    ) in cases.into_iter().zip(actual)
    {
        assert_eq!(actual_chain, chain, "{}: chain", profile.name());
        assert_eq!(
            actual_namespace,
            namespace,
            "{}: caip2_namespace",
            profile.name()
        );
        assert_eq!(
            actual_suite_forms,
            suite_forms,
            "{}: suite_chain_forms",
            profile.name()
        );
        assert_eq!(
            actual_principal,
            principal,
            "{}: principal_form",
            profile.name()
        );
        assert_eq!(
            actual_local_dev,
            local_dev,
            "{}: is_local_dev_profile",
            profile.name()
        );
    }
} // network_profile_projects_onto_upstream_chain_and_protocol_identifiers

/// Covers: ST-01, BRANCH-TRACE-EXPORT-TLS-NONE, BRANCH-TRACE-EXPORT-TLS-REQUIRED, BRANCH-TRACE-EXPORT-ADMIT-TLS-FORM-VALID, BRANCH-TRACE-EXPORT-ADMIT-TLS-FORM-MISMATCH
/// Contract: TraceExportTargetIdentifier::None does not require TLS 1.3 and admits only None TLS profile form; OtlpGrpcTls13 and OtlpHttpTls13 require 0-RTT-rejecting TLS 1.3 and admit Some(TlsProfileDescriptorFormDescriptor) while refusing None.
/// Arrange: all three TraceExportTargetIdentifier variants paired with None and both TlsProfileDescriptorFormDescriptor variants.
/// Act: invoke requires_zero_rtt_rejecting_tls13() and admits_tls_profile_form() across all target/form combinations.
/// Assert: None returns false for TLS requirement and true only for None form; remote targets return true for TLS requirement and true only for Some(form).
#[test]
fn trace_export_target_enforces_zero_rtt_rejecting_tls13_profile_presence() {
    // Arrange
    let pinned = TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel;
    let webpki = TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint;
    let cases = [
        (TraceExportTargetIdentifier::None, false, true, false, false),
        (
            TraceExportTargetIdentifier::OtlpGrpcTls13,
            true,
            false,
            true,
            true,
        ),
        (
            TraceExportTargetIdentifier::OtlpHttpTls13,
            true,
            false,
            true,
            true,
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|&(target, _, _, _, _)| {
            (
                target.requires_zero_rtt_rejecting_tls13(),
                target.admits_tls_profile_form(None),
                target.admits_tls_profile_form(Some(pinned)),
                target.admits_tls_profile_form(Some(webpki)),
            )
        })
        .collect();

    // Assert
    assert_eq!(cases.len(), TraceExportTargetIdentifier::ALL.len());
    for (
        (target, req_tls, admit_none, admit_pinned, admit_webpki),
        (actual_req_tls, actual_none, actual_pinned, actual_webpki),
    ) in cases.into_iter().zip(actual)
    {
        assert_eq!(
            actual_req_tls,
            req_tls,
            "{}: requires_zero_rtt_rejecting_tls13",
            target.name()
        );
        assert_eq!(actual_none, admit_none, "{}: admits None", target.name());
        assert_eq!(
            actual_pinned,
            admit_pinned,
            "{}: admits PinnedMlDsa87Channel",
            target.name()
        );
        assert_eq!(
            actual_webpki,
            admit_webpki,
            "{}: admits WebPkiBrowserEndpoint",
            target.name()
        );
    }
} // trace_export_target_enforces_zero_rtt_rejecting_tls13_profile_presence

/// Covers: SI-19, SI-20, ST-07, PCN-CACHE-ONLY-MODE, BRANCH-CONSENT-ITEM-AVAILABLE, BRANCH-CONSENT-ITEM-RESERVED-UNAVAILABLE, BRANCH-CONSENT-ITEM-SHOWN-AT-INSTALL-TRUE, BRANCH-CONSENT-ITEM-SHOWN-AT-INSTALL-FALSE, BRANCH-CONSENT-ITEM-PRESENCE-TRUE, BRANCH-CONSENT-ITEM-PRESENCE-FALSE, BRANCH-CONSENT-ITEM-LINKED-SETTING-SOME, BRANCH-CONSENT-ITEM-LINKED-SETTING-NONE
/// Contract: ConsentItemIdentifier classifies MVP availability/editability (false solely on AccountLink), install-time visibility (6 items), XA-02 local-presence requirement (8 items), and linked SettingIdentifier (8 items with Some, CustodyUserPresence and PaidDogfoodFunding with None).
/// Arrange: table of all ten ConsentItemIdentifier variants paired with expected availability, editability, install visibility, local-presence, and linked setting.
/// Act: invoke is_available_in_mvp(), is_editable_in_mvp(), shown_at_install(), requires_local_presence(), and linked_setting() on every variant.
/// Assert: every variant matches all five expected projections exactly.
#[test]
fn consent_item_predicates_classify_availability_install_presence_and_setting_links() {
    // Arrange
    let cases = [
        (
            ConsentItemIdentifier::AutomaticGrantRequests,
            true,
            true,
            true,
            true,
            Some(SettingIdentifier::AutomaticGrantRequests),
        ),
        (
            ConsentItemIdentifier::CiphertextPrefetch,
            true,
            true,
            true,
            true,
            Some(SettingIdentifier::PrefetchCiphertextPendingGrants),
        ),
        (
            ConsentItemIdentifier::CacheOnlyMode,
            true,
            true,
            true,
            true,
            Some(SettingIdentifier::CacheOnlyMode),
        ),
        (
            ConsentItemIdentifier::FirstRunClosureDoublingDisclosure,
            true,
            true,
            true,
            false,
            Some(SettingIdentifier::PrivacyFirstRunDisclosureReplay),
        ),
        (
            ConsentItemIdentifier::OsPermissionOrFirewall,
            true,
            true,
            true,
            true,
            Some(SettingIdentifier::SeedingFirewallConsentPolicy),
        ),
        (
            ConsentItemIdentifier::PackageManagerRedirect,
            true,
            true,
            true,
            true,
            Some(SettingIdentifier::PackageManagerRedirectScope),
        ),
        (
            ConsentItemIdentifier::CustodyUserPresence,
            true,
            true,
            false,
            true,
            None,
        ),
        (
            ConsentItemIdentifier::RecoveryConfirmation,
            true,
            true,
            false,
            true,
            Some(SettingIdentifier::IdentityRecoveryMethod),
        ),
        (
            ConsentItemIdentifier::PaidDogfoodFunding,
            true,
            true,
            false,
            true,
            None,
        ),
        (
            ConsentItemIdentifier::AccountLink,
            false,
            false,
            false,
            false,
            Some(SettingIdentifier::ConsentWebsiteAccountLink),
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|&(item, _, _, _, _, _)| {
            (
                item.is_available_in_mvp(),
                item.is_editable_in_mvp(),
                item.shown_at_install(),
                item.requires_local_presence(),
                item.linked_setting(),
            )
        })
        .collect();

    // Assert
    assert_eq!(cases.len(), ConsentItemIdentifier::ALL.len());
    for (
        (item, avail, editable, install, presence, linked),
        (actual_avail, actual_editable, actual_install, actual_presence, actual_linked),
    ) in cases.into_iter().zip(actual)
    {
        assert_eq!(actual_avail, avail, "{}: is_available_in_mvp", item.name());
        assert_eq!(
            actual_editable,
            editable,
            "{}: is_editable_in_mvp",
            item.name()
        );
        assert_eq!(actual_install, install, "{}: shown_at_install", item.name());
        assert_eq!(
            actual_presence,
            presence,
            "{}: requires_local_presence",
            item.name()
        );
        assert_eq!(actual_linked, linked, "{}: linked_setting", item.name());
    }
} // consent_item_predicates_classify_availability_install_presence_and_setting_links
