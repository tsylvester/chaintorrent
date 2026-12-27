//! Unit tests covering `MacosDirectorySourceKind` ordering/spellings/wire codes, `MacosPlatformPathsError` classification across all variants, and `From` conversions for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyPrimitiveError,
};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpec, PathSyntaxKind,
    PlatformPathsDeclarationDomain, PlatformPathsDeclarationError,
    PlatformPathsTransientFailureClass, PrincipalPermissionScope, StoreRootFormDescriptor,
    StoreRootFormDescriptorParams, StoreRootKind, StoreRootPathByteLimit, StoreRootSlotSpec,
    ValidatedStoreRootSlotSpecParams,
};
use platform_paths_port::error::{
    PlatformPathsDisposition, PlatformPathsFailedCapability, PlatformPathsRecoveryAction,
};
use platform_paths_port::port::{PlatformPathsPortDomain, PlatformPathsPortProductError};
use protocol_products::deployment_identity::{DeploymentIdentityError, PrincipalIdFormDescriptor};

use super::{MacosDirectorySourceKind, MacosPlatformPathsError};

const fn sample_store_root_form(kind: StoreRootKind) -> StoreRootFormDescriptor {
    let spec = StoreRootSlotSpec::from_validated(ValidatedStoreRootSlotSpecParams {
        path_syntax: PathSyntaxKind::PosixAbsolute,
        permission_scope: PrincipalPermissionScope::HolderUserExclusive,
        path_byte_limit: StoreRootPathByteLimit::max_limit(),
    });
    StoreRootFormDescriptor::for_kind(StoreRootFormDescriptorParams {
        store_root_kind: kind,
        spec,
    })
}

const fn sample_host_target_form(syntax: PathSyntaxKind) -> HostTargetFormDescriptor {
    let spec = HostTargetSpec {
        architecture: HostArchitectureIdentifier::Aarch64,
        permission_scope: PrincipalPermissionScope::HolderUserExclusive,
    };
    match syntax {
        PathSyntaxKind::PosixAbsolute => HostTargetFormDescriptor::PosixAbsolute(spec),
        PathSyntaxKind::WindowsAbsolute => HostTargetFormDescriptor::WindowsAbsolute(spec),
    }
}

// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-MACOS-SOURCE-CLOSED-SET-ORDER, BRANCH-MACOS-SOURCE-SPELLING-AND-WIRE-CODE
// Contract: MacosDirectorySourceKind::ALL matches BTreeSet derived Ord order, carries strictly ascending nonzero wire codes 1..=6, and maps every variant to its distinct canonical lowercase snake-case spelling.
// Arrange: Expected (variant, name, wire_code) table for all 6 MacosDirectorySourceKind variants.
// Act: Insert ALL into a BTreeSet, check adjacent Ord/wire_code ordering, and inspect name() and wire_code() on every variant.
// Assert: BTreeSet iteration matches ALL identically, adjacent elements are strictly ascending in Ord and wire_code, and every variant has its exact canonical name and nonzero wire code.
#[test]
fn macos_directory_source_kind_order_names_and_wire_codes_are_canonical() {
    // Arrange
    let expected = [
        (
            MacosDirectorySourceKind::HomeEnvironment,
            "home_environment",
            1_u8,
        ),
        (
            MacosDirectorySourceKind::ApplicationSupportDirectory,
            "application_support_directory",
            2_u8,
        ),
        (
            MacosDirectorySourceKind::CachesDirectory,
            "caches_directory",
            3_u8,
        ),
        (
            MacosDirectorySourceKind::LogsDirectory,
            "logs_directory",
            4_u8,
        ),
        (
            MacosDirectorySourceKind::TemporaryDirectory,
            "temporary_directory",
            5_u8,
        ),
        (
            MacosDirectorySourceKind::ServicePrincipalRootDirectory,
            "service_principal_root_directory",
            6_u8,
        ),
    ];

    // Act
    let btree_ordered: Vec<MacosDirectorySourceKind> = MacosDirectorySourceKind::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let observed: Vec<(MacosDirectorySourceKind, &'static str, u8)> = MacosDirectorySourceKind::ALL
        .into_iter()
        .map(|kind| (kind, kind.name(), kind.wire_code()))
        .collect();
    let distinct_names: BTreeSet<&'static str> =
        observed.iter().map(|(_, name, _)| *name).collect();
    let distinct_codes: BTreeSet<u8> = observed.iter().map(|(_, _, code)| *code).collect();

    // Assert
    assert_eq!(btree_ordered.as_slice(), &MacosDirectorySourceKind::ALL);
    assert_eq!(observed.as_slice(), &expected);
    assert_eq!(distinct_names.len(), expected.len());
    assert_eq!(distinct_codes.len(), expected.len());
    for pair in MacosDirectorySourceKind::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
        assert_ne!(pair[0].wire_code(), 0_u8);
        assert_ne!(pair[1].wire_code(), 0_u8);
    }
} // macos_directory_source_kind_order_names_and_wire_codes_are_canonical

// Covers: SI-03, ST-02, XA-04, BRANCH-CLASSIFY-HOST-AND-SYNTAX-REFUSAL
// Contract: Host OS, host architecture, and path syntax mismatches classify as non-retryable ValueRefusal under AdapterSelectionAndHostDetection with SelectSupportedPlatformMember and no single-root attribution.
// Arrange: All three host/syntax refusal variants of MacosPlatformPathsError.
// Act: Query disposition, failed_capability, recovery_action, store_root, is_retryable, and transient_failure_class for each variant.
// Assert: Every variant returns ValueRefusal, AdapterSelectionAndHostDetection, SelectSupportedPlatformMember, None store_root, false is_retryable, and None transient_failure_class.
#[test]
fn host_and_syntax_refusals_classify_under_adapter_selection() {
    // Arrange
    let cases = [
        MacosPlatformPathsError::UnsupportedHostOperatingSystem,
        MacosPlatformPathsError::UnsupportedHostArchitecture {
            architecture: HostArchitectureIdentifier::X86_64,
        },
        MacosPlatformPathsError::UnsupportedPathSyntax {
            actual_syntax: PathSyntaxKind::WindowsAbsolute,
        },
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|err| {
            (
                err.disposition(),
                err.failed_capability(),
                err.recovery_action(),
                err.store_root(),
                err.is_retryable(),
                err.transient_failure_class(),
            )
        })
        .collect();

    // Assert
    for result in results {
        assert_eq!(
            result,
            (
                PlatformPathsDisposition::ValueRefusal,
                PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
                PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
                None,
                false,
                None,
            )
        );
    }
} // host_and_syntax_refusals_classify_under_adapter_selection

// Covers: SI-05, XA-04, BRANCH-CLASSIFY-PERMISSION-SCOPE-REFUSAL
// Contract: NonExclusivePermissionScope classifies as a non-retryable ValueRefusal under HolderPrincipalScope with VerifyHolderPrincipalPermissions and attributed store_root.
// Arrange: NonExclusivePermissionScope variants covering both PrincipalPermissionScope values and distinct StoreRootKind values.
// Act: Query classification accessors on each variant.
// Assert: Each returns ValueRefusal, HolderPrincipalScope, VerifyHolderPrincipalPermissions, Some(store_root), false is_retryable, and None transient_failure_class.
#[test]
fn non_exclusive_permission_scope_classifies_under_holder_principal_scope() {
    // Arrange
    let cases = [
        (
            StoreRootKind::Config,
            MacosPlatformPathsError::NonExclusivePermissionScope {
                store_root: StoreRootKind::Config,
                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
            },
        ),
        (
            StoreRootKind::JobStore,
            MacosPlatformPathsError::NonExclusivePermissionScope {
                store_root: StoreRootKind::JobStore,
                permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(expected_root, err)| {
            (
                *expected_root,
                err.disposition(),
                err.failed_capability(),
                err.recovery_action(),
                err.store_root(),
                err.is_retryable(),
                err.transient_failure_class(),
            )
        })
        .collect();

    // Assert
    for (expected_root, disp, cap, rec, root, retryable, transient) in results {
        assert_eq!(disp, PlatformPathsDisposition::ValueRefusal);
        assert_eq!(cap, PlatformPathsFailedCapability::HolderPrincipalScope);
        assert_eq!(
            rec,
            PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions
        );
        assert_eq!(root, Some(expected_root));
        assert!(!retryable);
        assert_eq!(transient, None);
    }
} // non_exclusive_permission_scope_classifies_under_holder_principal_scope

// Covers: ST-02, XA-04, BRANCH-CLASSIFY-LAYOUT-AND-DECLARATION-REFUSAL
// Contract: Path-limit, root-coincidence, and Declaration refusals classify as non-retryable ValueRefusal under StoreRootDirectoryLayout with ConfigureDistinctBoundedStoreRoots, extracting Some(store_root) for root-carrying variants and None otherwise.
// Arrange: StoreRootPathExceedsLimit, CoincidingStoreRoots, all three root-carrying PlatformPathsDeclarationError variants, and a non-root-carrying PlatformPathsDeclarationError variant.
// Act: Query classification accessors for every case.
// Assert: Every case classifies as ValueRefusal / StoreRootDirectoryLayout / ConfigureDistinctBoundedStoreRoots / non-retryable / None transient class, with exact expected Option<StoreRootKind>.
#[test]
fn layout_and_declaration_refusals_classify_under_store_root_layout() {
    // Arrange
    let cases = [
        (
            Some(StoreRootKind::PlaintextCas),
            MacosPlatformPathsError::StoreRootPathExceedsLimit {
                store_root: StoreRootKind::PlaintextCas,
                actual_bytes: 2_048,
                max_path_bytes: StoreRootPathByteLimit::max_limit(),
            },
        ),
        (
            Some(StoreRootKind::CiphertextStore),
            MacosPlatformPathsError::CoincidingStoreRoots {
                left_root: StoreRootKind::CiphertextStore,
                right_root: StoreRootKind::Temporary,
            },
        ),
        (
            Some(StoreRootKind::LogsAndMetrics),
            MacosPlatformPathsError::Declaration(
                PlatformPathsDeclarationError::MissingStoreRootDescriptor {
                    missing_root: StoreRootKind::LogsAndMetrics,
                },
            ),
        ),
        (
            Some(StoreRootKind::Config),
            MacosPlatformPathsError::Declaration(
                PlatformPathsDeclarationError::StoreRootDescriptorKindMismatch {
                    slot: StoreRootKind::Config,
                    actual_kind: StoreRootKind::JobStore,
                },
            ),
        ),
        (
            Some(StoreRootKind::Temporary),
            MacosPlatformPathsError::Declaration(
                PlatformPathsDeclarationError::InconsistentStoreRootSlotSpec {
                    slot: StoreRootKind::Temporary,
                },
            ),
        ),
        (
            None,
            MacosPlatformPathsError::Declaration(
                PlatformPathsDeclarationError::UnknownIdentifierName {
                    domain: PlatformPathsDeclarationDomain::StoreRootKind,
                },
            ),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(expected_root, err)| {
            (
                *expected_root,
                err.disposition(),
                err.failed_capability(),
                err.recovery_action(),
                err.store_root(),
                err.is_retryable(),
                err.transient_failure_class(),
            )
        })
        .collect();

    // Assert
    for (expected_root, disp, cap, rec, root, retryable, transient) in results {
        assert_eq!(disp, PlatformPathsDisposition::ValueRefusal);
        assert_eq!(cap, PlatformPathsFailedCapability::StoreRootDirectoryLayout);
        assert_eq!(
            rec,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots
        );
        assert_eq!(root, expected_root);
        assert!(!retryable);
        assert_eq!(transient, None);
    }
} // layout_and_declaration_refusals_classify_under_store_root_layout

// Covers: SI-03, SI-05, XA-04, BRANCH-CLASSIFY-PRE-EFFECT-OS-DISCOVERY-FAILURE
// Contract: MissingMacosBaseDirectory, TransientOsDiscoveryFailure, and DiscoveryDeadlineExceeded classify as PreEffectFailure under OsDirectoryDiscoveryBoundary with RetryDiscoveryOrRunRepair and None store_root, with only TransientOsDiscoveryFailure retryable.
// Arrange: MissingMacosBaseDirectory, TransientOsDiscoveryFailure for both transient failure classes, and DiscoveryDeadlineExceeded.
// Act: Query classification accessors for each variant.
// Assert: All return PreEffectFailure, OsDirectoryDiscoveryBoundary, RetryDiscoveryOrRunRepair, None store_root; only TransientOsDiscoveryFailure returns is_retryable == true and Some(failure_class).
#[test]
fn os_discovery_failures_classify_as_pre_effect_with_transient_retryability() {
    // Arrange
    let cases = [
        (
            false,
            None,
            MacosPlatformPathsError::MissingMacosBaseDirectory {
                source: MacosDirectorySourceKind::HomeEnvironment,
                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
            },
        ),
        (
            true,
            Some(PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy),
            MacosPlatformPathsError::TransientOsDiscoveryFailure {
                source: MacosDirectorySourceKind::CachesDirectory,
                failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
                attempts_made: 2,
            },
        ),
        (
            true,
            Some(PlatformPathsTransientFailureClass::PlatformDirectoryApiTemporarilyUnavailable),
            MacosPlatformPathsError::TransientOsDiscoveryFailure {
                source: MacosDirectorySourceKind::ServicePrincipalRootDirectory,
                failure_class:
                    PlatformPathsTransientFailureClass::PlatformDirectoryApiTemporarilyUnavailable,
                attempts_made: 3,
            },
        ),
        (
            false,
            None,
            MacosPlatformPathsError::DiscoveryDeadlineExceeded {
                source: MacosDirectorySourceKind::TemporaryDirectory,
                deadline_millis: 2_000,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(expected_retryable, expected_transient, err)| {
            (
                *expected_retryable,
                *expected_transient,
                err.disposition(),
                err.failed_capability(),
                err.recovery_action(),
                err.store_root(),
                err.is_retryable(),
                err.transient_failure_class(),
            )
        })
        .collect();

    // Assert
    for (expected_retryable, expected_transient, disp, cap, rec, root, retryable, transient) in
        results
    {
        assert_eq!(disp, PlatformPathsDisposition::PreEffectFailure);
        assert_eq!(
            cap,
            PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary
        );
        assert_eq!(rec, PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair);
        assert_eq!(root, None);
        assert_eq!(retryable, expected_retryable);
        assert_eq!(transient, expected_transient);
    }
} // os_discovery_failures_classify_as_pre_effect_with_transient_retryability

// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-CLASSIFY-PORT-PRODUCT-REFUSAL
// Contract: PortProduct variants classify as non-retryable ValueRefusal matching PlatformPathsPortProductError::into_platform_paths_error across HolderPrincipalScope, ExecutionIdempotencyGuard, AdapterSelectionAndHostDetection, and StoreRootDirectoryLayout, extracting exact Option<StoreRootKind> including root-carrying Declaration(_).
// Arrange: Representative PortProduct variants across every capability/recovery bucket and store-root-carrying variant.
// Act: Query classification accessors on every PortProduct case.
// Assert: Every case matches its exact expected capability, recovery action, and Option<StoreRootKind> with ValueRefusal, false is_retryable, and None transient_failure_class.
#[test]
fn port_product_refusals_classify_matching_port_product_error_domains() {
    // Arrange
    let cases = [
        (
            PlatformPathsFailedCapability::HolderPrincipalScope,
            PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
            None,
            MacosPlatformPathsError::PortProduct(
                PlatformPathsPortProductError::HolderPrincipalSlotFormMismatch {
                    expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    actual_form: PrincipalIdFormDescriptor::EvmBytes20,
                },
            ),
        ),
        (
            PlatformPathsFailedCapability::HolderPrincipalScope,
            PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
            None,
            MacosPlatformPathsError::PortProduct(
                PlatformPathsPortProductError::DeploymentIdentity(
                    DeploymentIdentityError::EmptyProductEncoding,
                ),
            ),
        ),
        (
            PlatformPathsFailedCapability::HolderPrincipalScope,
            PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
            Some(StoreRootKind::JobStore),
            MacosPlatformPathsError::PortProduct(
                PlatformPathsPortProductError::EncodedStoreRootPrincipalFormMismatch {
                    store_root_kind: StoreRootKind::JobStore,
                    expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    decoded_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                },
            ),
        ),
        (
            PlatformPathsFailedCapability::ExecutionIdempotencyGuard,
            PlatformPathsRecoveryAction::InspectExecutionStateWithFreshKey,
            None,
            MacosPlatformPathsError::PortProduct(
                PlatformPathsPortProductError::UnadmittedExecutionScope {
                    scope_kind: ExecutionIdempotencyScopeKind::SagaCompensation,
                },
            ),
        ),
        (
            PlatformPathsFailedCapability::ExecutionIdempotencyGuard,
            PlatformPathsRecoveryAction::InspectExecutionStateWithFreshKey,
            None,
            MacosPlatformPathsError::PortProduct(
                PlatformPathsPortProductError::IdempotencyPrimitive(
                    IdempotencyPrimitiveError::ZeroCorrelationId,
                ),
            ),
        ),
        (
            PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
            PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
            None,
            MacosPlatformPathsError::PortProduct(
                PlatformPathsPortProductError::HostTargetFormMismatch {
                    expected_form: sample_host_target_form(PathSyntaxKind::PosixAbsolute),
                    actual_form: sample_host_target_form(PathSyntaxKind::WindowsAbsolute),
                },
            ),
        ),
        (
            PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
            PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
            None,
            MacosPlatformPathsError::PortProduct(
                PlatformPathsPortProductError::InvalidHostTargetEncodingLength {
                    actual_bytes: 2,
                    expected_bytes: 4,
                },
            ),
        ),
        (
            PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
            PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
            None,
            MacosPlatformPathsError::PortProduct(
                PlatformPathsPortProductError::EncodedHostTargetDescriptorMismatch {
                    expected_form: sample_host_target_form(PathSyntaxKind::PosixAbsolute),
                    decoded_form: sample_host_target_form(PathSyntaxKind::WindowsAbsolute),
                },
            ),
        ),
        (
            PlatformPathsFailedCapability::StoreRootDirectoryLayout,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            Some(StoreRootKind::Config),
            MacosPlatformPathsError::PortProduct(
                PlatformPathsPortProductError::StoreRootFormMismatch {
                    expected_form: sample_store_root_form(StoreRootKind::Config),
                    actual_form: sample_store_root_form(StoreRootKind::Temporary),
                },
            ),
        ),
        (
            PlatformPathsFailedCapability::StoreRootDirectoryLayout,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            Some(StoreRootKind::PlaintextCas),
            MacosPlatformPathsError::PortProduct(
                PlatformPathsPortProductError::EncodedStoreRootDescriptorMismatch {
                    expected_form: sample_store_root_form(StoreRootKind::PlaintextCas),
                    decoded_form: sample_store_root_form(StoreRootKind::Config),
                },
            ),
        ),
        (
            PlatformPathsFailedCapability::StoreRootDirectoryLayout,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            Some(StoreRootKind::CiphertextStore),
            MacosPlatformPathsError::PortProduct(
                PlatformPathsPortProductError::MissingDiscoveredStoreRoot {
                    missing_root: StoreRootKind::CiphertextStore,
                },
            ),
        ),
        (
            PlatformPathsFailedCapability::StoreRootDirectoryLayout,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            Some(StoreRootKind::LogsAndMetrics),
            MacosPlatformPathsError::PortProduct(
                PlatformPathsPortProductError::CoincidingStoreRootDirectories {
                    left_root: StoreRootKind::LogsAndMetrics,
                    right_root: StoreRootKind::Temporary,
                },
            ),
        ),
        (
            PlatformPathsFailedCapability::StoreRootDirectoryLayout,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            Some(StoreRootKind::JobStore),
            MacosPlatformPathsError::PortProduct(PlatformPathsPortProductError::Declaration(
                PlatformPathsDeclarationError::MissingStoreRootDescriptor {
                    missing_root: StoreRootKind::JobStore,
                },
            )),
        ),
        (
            PlatformPathsFailedCapability::StoreRootDirectoryLayout,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            None,
            MacosPlatformPathsError::PortProduct(PlatformPathsPortProductError::SecretWrapper(
                SecretWrapperError::EmptyDigestKey,
            )),
        ),
        (
            PlatformPathsFailedCapability::StoreRootDirectoryLayout,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            None,
            MacosPlatformPathsError::PortProduct(
                PlatformPathsPortProductError::UnrecognizedIdentifierName {
                    domain: PlatformPathsPortDomain::PortDomain,
                },
            ),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(expected_cap, expected_rec, expected_root, err)| {
            (
                *expected_cap,
                *expected_rec,
                *expected_root,
                err.disposition(),
                err.failed_capability(),
                err.recovery_action(),
                err.store_root(),
                err.is_retryable(),
                err.transient_failure_class(),
            )
        })
        .collect();

    // Assert
    for (expected_cap, expected_rec, expected_root, disp, cap, rec, root, retryable, transient) in
        results
    {
        assert_eq!(disp, PlatformPathsDisposition::ValueRefusal);
        assert_eq!(cap, expected_cap);
        assert_eq!(rec, expected_rec);
        assert_eq!(root, expected_root);
        assert!(!retryable);
        assert_eq!(transient, None);
    }
} // port_product_refusals_classify_matching_port_product_error_domains
