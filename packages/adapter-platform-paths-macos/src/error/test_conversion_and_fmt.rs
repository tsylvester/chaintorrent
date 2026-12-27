//! Unit tests covering `into_platform_paths_error` conversions, secret-free `Display`, `std::error::Error::source`, and `Send + Sync + 'static` bounds for [`super`].

use std::error::Error as _;

use platform_paths_port::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsDeclarationError,
    PlatformPathsIdentifier, PlatformPathsInputSlot, PlatformPathsSlot,
    PlatformPathsTransientFailureClass, PrincipalPermissionScope, StoreRootFormDescriptor,
    StoreRootFormDescriptorParams, StoreRootKind, StoreRootPathByteLimit, StoreRootSlotSpec,
    ValidatedStoreRootSlotSpecParams,
};
use platform_paths_port::error::{PlatformPathsDisposition, PlatformPathsRefusalDetail};
use platform_paths_port::port::{
    PlatformPathsPortProductError, ProductErrorToFamilyErrorParamsOverrides,
    build_product_error_to_family_error_params,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::MACOS_PLATFORM_PATHS_MEMBER;

use super::{MacosDirectorySourceKind, MacosPlatformPathsError};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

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

// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-INTO-FAMILY-ERROR-PORT-PRODUCT
// Contract: PortProduct conversion normalizes member to Some(PlatformPathsIdentifier::Macos), preserves execution_key and principal_form, maps outer slot-form mismatches to ReceiptFormRefusal, and preserves other product errors via downcast_member_source::<PlatformPathsPortProductError>().
// Arrange: Two PortProduct errors (one outer slot-form mismatch StoreRootFormMismatch and one non-form-mismatch CoincidingStoreRootDirectories) and ProductErrorToFamilyErrorParams built via build_product_error_to_family_error_params with member set to Some(Linux) to prove Macos normalization.
// Act: Convert both errors via into_platform_paths_error.
// Assert: Both carry member == Some(Macos), preserved execution_key and principal_form, ValueRefusal, and zero unconsumed single-use inputs; the slot mismatch exposes ReceiptFormRefusal and the non-mismatch downcasts to the exact PlatformPathsPortProductError.
#[test]
fn into_platform_paths_error_delegates_port_product_and_stamps_macos_member() {
    // Arrange
    assert_send_sync_static::<MacosDirectorySourceKind>();
    assert_send_sync_static::<MacosPlatformPathsError>();
    let params =
        build_product_error_to_family_error_params(ProductErrorToFamilyErrorParamsOverrides {
            member: Some(Some(PlatformPathsIdentifier::Linux)),
            principal_form: Some(Some(PrincipalIdFormDescriptor::ProtocolBytes64)),
            ..Default::default()
        });
    let slot_mismatch_product = PlatformPathsPortProductError::StoreRootFormMismatch {
        expected_form: sample_store_root_form(StoreRootKind::PlaintextCas),
        actual_form: sample_store_root_form(StoreRootKind::Temporary),
    };
    let input_mismatch_product = PlatformPathsPortProductError::HolderPrincipalSlotFormMismatch {
        expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        actual_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let opaque_product = PlatformPathsPortProductError::CoincidingStoreRootDirectories {
        left_root: StoreRootKind::Config,
        right_root: StoreRootKind::JobStore,
    };

    // Act
    let slot_family_err = MacosPlatformPathsError::PortProduct(slot_mismatch_product)
        .into_platform_paths_error(params);
    let input_family_err = MacosPlatformPathsError::PortProduct(input_mismatch_product)
        .into_platform_paths_error(params);
    let opaque_family_err = MacosPlatformPathsError::PortProduct(opaque_product.clone())
        .into_platform_paths_error(params);

    // Assert
    assert_eq!(
        slot_family_err.disposition(),
        PlatformPathsDisposition::ValueRefusal
    );
    assert_eq!(
        slot_family_err.context().member,
        Some(MACOS_PLATFORM_PATHS_MEMBER)
    );
    assert_eq!(
        slot_family_err.context().execution_key,
        params.execution_key
    );
    assert_eq!(
        slot_family_err.context().principal_form,
        params.principal_form
    );
    assert_eq!(
        slot_family_err.context().store_root,
        Some(StoreRootKind::PlaintextCas)
    );
    assert_eq!(slot_family_err.unconsumed_single_use_count(), 0);
    assert_eq!(
        slot_family_err.refusal_detail(),
        Some(&PlatformPathsRefusalDetail::ReceiptFormRefusal {
            expected_slot: PlatformPathsSlot::Output(StoreRootKind::PlaintextCas),
        })
    );

    assert_eq!(
        input_family_err.context().member,
        Some(MACOS_PLATFORM_PATHS_MEMBER)
    );
    assert_eq!(
        input_family_err.refusal_detail(),
        Some(&PlatformPathsRefusalDetail::ReceiptFormRefusal {
            expected_slot: PlatformPathsSlot::Input(PlatformPathsInputSlot::HolderPrincipal),
        })
    );

    assert_eq!(
        opaque_family_err.disposition(),
        PlatformPathsDisposition::ValueRefusal
    );
    assert_eq!(
        opaque_family_err.context().member,
        Some(MACOS_PLATFORM_PATHS_MEMBER)
    );
    assert_eq!(
        opaque_family_err.context().execution_key,
        params.execution_key
    );
    assert_eq!(
        opaque_family_err.context().principal_form,
        params.principal_form
    );
    assert_eq!(
        opaque_family_err.context().store_root,
        Some(StoreRootKind::Config)
    );
    assert_eq!(opaque_family_err.unconsumed_single_use_count(), 0);
    assert_eq!(
        opaque_family_err.downcast_member_source::<PlatformPathsPortProductError>(),
        Some(&opaque_product)
    );
} // into_platform_paths_error_delegates_port_product_and_stamps_macos_member

// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-INTO-FAMILY-ERROR-MEMBER-SOURCE
// Contract: Every non-PortProduct MacosPlatformPathsError variant converts via PlatformPathsError::from_member_source with Macos attribution, preserved execution_key and principal_form, matching disposition/store_root/failed_capability/recovery_action, zero unconsumed single-use inputs, and downcastable &MacosPlatformPathsError.
// Arrange: All ten non-PortProduct variants of MacosPlatformPathsError and ProductErrorToFamilyErrorParams with member set to None.
// Act: Convert each variant via into_platform_paths_error.
// Assert: Each PlatformPathsError carries exact disposition, context fields with member == Some(Macos), zero single-use wrappers, None refusal_detail, and downcast_member_source::<MacosPlatformPathsError>() equal to the original error.
#[test]
fn into_platform_paths_error_boxes_all_non_port_product_variants_as_member_source() {
    // Arrange
    let params =
        build_product_error_to_family_error_params(ProductErrorToFamilyErrorParamsOverrides {
            member: Some(None),
            principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
            ..Default::default()
        });
    let variants = [
        MacosPlatformPathsError::UnsupportedHostOperatingSystem,
        MacosPlatformPathsError::UnsupportedHostArchitecture {
            architecture: HostArchitectureIdentifier::X86_64,
        },
        MacosPlatformPathsError::UnsupportedPathSyntax {
            actual_syntax: PathSyntaxKind::WindowsAbsolute,
        },
        MacosPlatformPathsError::NonExclusivePermissionScope {
            store_root: StoreRootKind::Config,
            permission_scope: PrincipalPermissionScope::HolderUserExclusive,
        },
        MacosPlatformPathsError::StoreRootPathExceedsLimit {
            store_root: StoreRootKind::PlaintextCas,
            actual_bytes: 5_000,
            max_path_bytes: StoreRootPathByteLimit::max_limit(),
        },
        MacosPlatformPathsError::CoincidingStoreRoots {
            left_root: StoreRootKind::CiphertextStore,
            right_root: StoreRootKind::JobStore,
        },
        MacosPlatformPathsError::MissingMacosBaseDirectory {
            source: MacosDirectorySourceKind::ApplicationSupportDirectory,
            permission_scope: PrincipalPermissionScope::HolderUserExclusive,
        },
        MacosPlatformPathsError::TransientOsDiscoveryFailure {
            source: MacosDirectorySourceKind::LogsDirectory,
            failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
            attempts_made: 2,
        },
        MacosPlatformPathsError::DiscoveryDeadlineExceeded {
            source: MacosDirectorySourceKind::TemporaryDirectory,
            deadline_millis: 1_500,
        },
        MacosPlatformPathsError::Declaration(
            PlatformPathsDeclarationError::MissingStoreRootDescriptor {
                missing_root: StoreRootKind::LogsAndMetrics,
            },
        ),
    ];

    // Act
    let converted: Vec<_> = variants
        .iter()
        .cloned()
        .map(|err| {
            let expected_disp = err.disposition();
            let expected_root = err.store_root();
            let expected_cap = err.failed_capability();
            let expected_rec = err.recovery_action();
            let family = err.clone().into_platform_paths_error(params);
            (
                err,
                expected_disp,
                expected_root,
                expected_cap,
                expected_rec,
                family,
            )
        })
        .collect();

    // Assert
    for (original, expected_disp, expected_root, expected_cap, expected_rec, family) in converted {
        assert_eq!(family.disposition(), expected_disp);
        assert_eq!(family.context().execution_key, params.execution_key);
        assert_eq!(family.context().member, Some(MACOS_PLATFORM_PATHS_MEMBER));
        assert_eq!(family.context().principal_form, params.principal_form);
        assert_eq!(family.context().store_root, expected_root);
        assert_eq!(family.context().failed_capability, expected_cap);
        assert_eq!(family.context().recovery_action, expected_rec);
        assert_eq!(family.unconsumed_single_use_count(), 0);
        assert_eq!(family.refusal_detail(), None);
        assert_eq!(
            family.downcast_member_source::<MacosPlatformPathsError>(),
            Some(&original)
        );
    }
} // into_platform_paths_error_boxes_all_non_port_product_variants_as_member_source

// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-DISPLAY-SECRET-FREE-AND-SOURCE
// Contract: Display writes non-empty secret-free, vendor-free diagnostics naming macos, failed_capability().name(), recovery_action().name(), and canonical closed-set spellings/bounds for every variant, while Error::source returns Some solely on Declaration and PortProduct.
// Arrange: All eleven variants of MacosPlatformPathsError alongside expected canonical substrings and expected Error::source presence.
// Act: Format each variant via Display and inspect std::error::Error::source().
// Assert: Every Display output contains "macos", its capability name, its recovery action name, and its variant-specific canonical tokens, never suggests chmod/bypass, and Error::source() matches expected presence.
#[test]
fn display_is_secret_free_and_error_source_chains_only_upstream_variants() {
    // Arrange
    let cases: [(MacosPlatformPathsError, &[&str], bool); 11] = [
        (
            MacosPlatformPathsError::UnsupportedHostOperatingSystem,
            &["macos"],
            false,
        ),
        (
            MacosPlatformPathsError::UnsupportedHostArchitecture {
                architecture: HostArchitectureIdentifier::Aarch64,
            },
            &["aarch64"],
            false,
        ),
        (
            MacosPlatformPathsError::UnsupportedPathSyntax {
                actual_syntax: PathSyntaxKind::WindowsAbsolute,
            },
            &["windows_absolute", "posix_absolute"],
            false,
        ),
        (
            MacosPlatformPathsError::NonExclusivePermissionScope {
                store_root: StoreRootKind::Config,
                permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
            },
            &["config", "service_principal_exclusive"],
            false,
        ),
        (
            MacosPlatformPathsError::StoreRootPathExceedsLimit {
                store_root: StoreRootKind::PlaintextCas,
                actual_bytes: 2_049,
                max_path_bytes: StoreRootPathByteLimit::min_limit(),
            },
            &["plaintext_cas", "2049", "16"],
            false,
        ),
        (
            MacosPlatformPathsError::CoincidingStoreRoots {
                left_root: StoreRootKind::Config,
                right_root: StoreRootKind::JobStore,
            },
            &["config", "job_store"],
            false,
        ),
        (
            MacosPlatformPathsError::MissingMacosBaseDirectory {
                source: MacosDirectorySourceKind::HomeEnvironment,
                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
            },
            &["home_environment", "holder_user_exclusive"],
            false,
        ),
        (
            MacosPlatformPathsError::TransientOsDiscoveryFailure {
                source: MacosDirectorySourceKind::CachesDirectory,
                failure_class:
                    PlatformPathsTransientFailureClass::PlatformDirectoryApiTemporarilyUnavailable,
                attempts_made: 3,
            },
            &[
                "caches_directory",
                "platform_directory_api_temporarily_unavailable",
                "3",
            ],
            false,
        ),
        (
            MacosPlatformPathsError::DiscoveryDeadlineExceeded {
                source: MacosDirectorySourceKind::ServicePrincipalRootDirectory,
                deadline_millis: 2_500,
            },
            &["service_principal_root_directory", "2500"],
            false,
        ),
        (
            MacosPlatformPathsError::Declaration(
                PlatformPathsDeclarationError::EmptyAcceptedPrincipalForms,
            ),
            &["declaration"],
            true,
        ),
        (
            MacosPlatformPathsError::PortProduct(
                PlatformPathsPortProductError::DiscoveredOutputFormsMismatch,
            ),
            &["port"],
            true,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(err, expected_tokens, expected_has_source)| {
            (
                err.to_string(),
                err.failed_capability().name(),
                err.recovery_action().name(),
                *expected_tokens,
                err.source().is_some(),
                *expected_has_source,
            )
        })
        .collect();

    // Assert
    for (rendered, cap_name, rec_name, expected_tokens, has_source, expected_has_source) in results
    {
        assert!(!rendered.is_empty());
        assert!(rendered.contains(MACOS_PLATFORM_PATHS_MEMBER.name()));
        assert!(rendered.contains(cap_name));
        assert!(rendered.contains(rec_name));
        assert!(!rendered.contains("chmod"));
        assert!(!rendered.contains("0777"));
        for token in expected_tokens {
            assert!(
                rendered.contains(token),
                "expected Display output `{rendered}` to contain `{token}`"
            );
        }
        assert_eq!(has_source, expected_has_source);
    }
} // display_is_secret_free_and_error_source_chains_only_upstream_variants

// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-FROM-UPSTREAM-ERRORS
// Contract: From<PlatformPathsDeclarationError> and From<PlatformPathsPortProductError> wrap upstream errors unchanged preserving whole-error equality and std::error::Error::source chaining.
// Arrange: One PlatformPathsDeclarationError and one PlatformPathsPortProductError.
// Act: Convert each via MacosPlatformPathsError::from and inspect equality and Error::source().
// Assert: Converted values equal explicit Declaration/PortProduct variants and Error::source() downcasts to the exact wrapped upstream error.
#[test]
fn from_upstream_errors_preserves_equality_and_error_source() {
    // Arrange
    let declaration_err = PlatformPathsDeclarationError::PathBytesOutOfBounds {
        max_path_bytes: 8,
        min_allowed: 16,
        max_allowed: 4_096,
    };
    let product_err = PlatformPathsPortProductError::EmptyProductEncoding;

    // Act
    let wrapped_declaration = MacosPlatformPathsError::from(declaration_err);
    let wrapped_product = MacosPlatformPathsError::from(product_err.clone());

    // Assert
    assert_eq!(
        wrapped_declaration,
        MacosPlatformPathsError::Declaration(declaration_err)
    );
    assert_eq!(
        wrapped_product,
        MacosPlatformPathsError::PortProduct(product_err.clone())
    );
    assert_eq!(
        wrapped_declaration
            .source()
            .and_then(|src| src.downcast_ref::<PlatformPathsDeclarationError>()),
        Some(&declaration_err)
    );
    assert_eq!(
        wrapped_product
            .source()
            .and_then(|src| src.downcast_ref::<PlatformPathsPortProductError>()),
        Some(&product_err)
    );
} // from_upstream_errors_preserves_equality_and_error_source
