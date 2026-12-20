//! Unit tests covering `PlatformPathsPortProductError::into_platform_paths_error`, `Display`, `Error::source`, and `IPlatformPathsPort` dynamic dispatch in [`super`].

use std::error::Error as _;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyPrimitiveError,
};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use protocol_products::deployment_identity::{DeploymentIdentityError, PrincipalIdFormDescriptor};

use crate::declaration::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpecOverrides,
    MIN_STORE_ROOT_PATH_BYTES, PathSyntaxKind, PlatformPathsDeclarationDomain,
    PlatformPathsDeclarationError, PlatformPathsInputSlot, PlatformPathsSlot,
    PrincipalPermissionScope, StoreRootFormDescriptor, StoreRootFormDescriptorParamsOverrides,
    StoreRootKind, StoreRootSlotSpecConstructorParamsOverrides, build_host_target_spec,
    build_store_root_form_descriptor_params, build_store_root_slot_spec,
};
use crate::error::{
    PlatformPathsDisposition, PlatformPathsErrorCause,
    PlatformPathsErrorConstructorParamsOverrides, PlatformPathsFailedCapability,
    PlatformPathsFailureContextOverrides, PlatformPathsRecoveryAction, PlatformPathsRefusalDetail,
    build_platform_paths_error, build_platform_paths_failure_context,
};

use super::{
    HostTargetProductConstructorParamsOverrides, IPlatformPathsPort, PlatformPathsCallFuture,
    PlatformPathsPortDomain, PlatformPathsPortParams, PlatformPathsPortPayload,
    PlatformPathsPortProductError, PlatformPathsProductRegressionCaseOverrides,
    PlatformPathsProductRegressionSample, ProductErrorToFamilyErrorParams,
    ProductErrorToFamilyErrorParamsOverrides, build_discovered_platform_paths,
    build_host_target_product, build_platform_paths_port_params, build_platform_paths_port_payload,
    build_platform_paths_product_regression_case, build_product_error_to_family_error_params,
};

/// Covers: SI-03, SI-05, ST-02, BRANCH-PRODUCT-ERROR-TO-RECEIPT-FORM-REFUSAL, BRANCH-PRODUCT-ERROR-DISPLAY-AND-SOURCE
/// Contract: outer slot-form mismatches convert to ValueRefusal ReceiptFormRefusal with matching capability/recovery context, zero single-use recovery, and non-empty secret-free Display.
/// Arrange: all four outer slot-form mismatch variants paired with ProductErrorToFamilyErrorParams.
/// Act: format Display and call into_platform_paths_error on each mismatch error.
/// Assert: Display is non-empty, each family error equals the whole expected ValueRefusal ReceiptFormRefusal PlatformPathsError with exact PlatformPathsFailureContext, and single-use recovery is empty.
#[test]
fn product_error_slot_form_mismatches_convert_to_receipt_form_refusal() {
    // Arrange
    let params = build_product_error_to_family_error_params(Default::default());
    let posix_host = HostTargetFormDescriptor::PosixAbsolute(build_host_target_spec(
        HostTargetSpecOverrides::default(),
    ));
    let win_host = HostTargetFormDescriptor::WindowsAbsolute(build_host_target_spec(
        HostTargetSpecOverrides {
            architecture: Some(HostArchitectureIdentifier::Aarch64),
            permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
        },
    ));
    let slot_spec = build_store_root_slot_spec(StoreRootSlotSpecConstructorParamsOverrides {
        path_syntax: Some(PathSyntaxKind::PosixAbsolute),
        permission_scope: Some(PrincipalPermissionScope::HolderUserExclusive),
        max_path_bytes: Some(MIN_STORE_ROOT_PATH_BYTES),
    });
    let cfg_form = StoreRootFormDescriptor::for_kind(build_store_root_form_descriptor_params(
        StoreRootFormDescriptorParamsOverrides {
            store_root_kind: Some(StoreRootKind::Config),
            spec: Some(slot_spec),
        },
    ));
    let tmp_form = StoreRootFormDescriptor::for_kind(build_store_root_form_descriptor_params(
        StoreRootFormDescriptorParamsOverrides {
            store_root_kind: Some(StoreRootKind::Temporary),
            spec: Some(slot_spec),
        },
    ));
    let cases: [(
        _,
        PlatformPathsSlot,
        Option<StoreRootKind>,
        PlatformPathsFailedCapability,
        PlatformPathsRecoveryAction,
    ); 4] = [
        (
            PlatformPathsPortProductError::HolderPrincipalSlotFormMismatch {
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            PlatformPathsSlot::Input(PlatformPathsInputSlot::HolderPrincipal),
            None,
            PlatformPathsFailedCapability::HolderPrincipalScope,
            PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
        ),
        (
            PlatformPathsPortProductError::DeploymentIdentity(
                DeploymentIdentityError::PrincipalIdFormMismatch {
                    expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    actual_form: PrincipalIdFormDescriptor::EvmBytes20,
                },
            ),
            PlatformPathsSlot::Input(PlatformPathsInputSlot::HolderPrincipal),
            None,
            PlatformPathsFailedCapability::HolderPrincipalScope,
            PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
        ),
        (
            PlatformPathsPortProductError::HostTargetFormMismatch {
                expected_form: posix_host,
                actual_form: win_host,
            },
            PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget),
            None,
            PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
            PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
        ),
        (
            PlatformPathsPortProductError::StoreRootFormMismatch {
                expected_form: cfg_form,
                actual_form: tmp_form,
            },
            PlatformPathsSlot::Output(StoreRootKind::Config),
            Some(StoreRootKind::Config),
            PlatformPathsFailedCapability::StoreRootDirectoryLayout,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(err, slot, root, cap, rec)| {
            let rendered = err.to_string();
            let family_err = err.into_platform_paths_error(params);
            (rendered, family_err, slot, root, cap, rec)
        })
        .collect();

    // Assert
    for (rendered, family_err, expected_slot, expected_root, expected_cap, expected_rec) in results
    {
        assert!(!rendered.is_empty());
        let expected_family_err =
            build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
                disposition: Some(PlatformPathsDisposition::ValueRefusal),
                context: Some(build_platform_paths_failure_context(
                    PlatformPathsFailureContextOverrides {
                        execution_key: Some(params.execution_key),
                        member: Some(params.member),
                        principal_form: Some(params.principal_form),
                        store_root: Some(expected_root),
                        failed_capability: Some(expected_cap),
                        recovery_action: Some(expected_rec),
                    },
                )),
                cause: Some(PlatformPathsErrorCause::RefusalDetail(
                    PlatformPathsRefusalDetail::ReceiptFormRefusal { expected_slot },
                )),
                unconsumed_single_use_inputs: Some(Vec::new()),
            });
        assert_eq!(family_err, expected_family_err);
        assert!(family_err.into_unconsumed_single_use_inputs().is_empty());
    }
} // product_error_slot_form_mismatches_convert_to_receipt_form_refusal

/// Covers: SI-03, SI-05, ST-02, BRANCH-PRODUCT-ERROR-TO-OPAQUE-MEMBER-SOURCE, BRANCH-PRODUCT-ERROR-DISPLAY-AND-SOURCE
/// Contract: every non-form-mismatch PlatformPathsPortProductError variant renders non-empty secret-free Display with exact Error::source chaining and converts into a ValueRefusal PlatformPathsError whose opaque member source downcasts back to the exact PlatformPathsPortProductError.
/// Arrange: representative PlatformPathsPortProductError values covering all 25 non-mismatch variants alongside ProductErrorToFamilyErrorParams.
/// Act: format Display, inspect Error::source(), and call into_platform_paths_error on each variant.
/// Assert: Display is non-empty, Error::source() presence matches wrapped vs leaf variants, each family error equals the whole expected ValueRefusal opaque-source PlatformPathsError, its downcast opaque source equals the exact PlatformPathsPortProductError, and single-use recovery is empty.
#[test]
fn product_error_non_mismatch_variants_box_as_opaque_member_sources_with_display_and_source() {
    // Arrange
    let params = build_product_error_to_family_error_params(Default::default());
    let posix_host = HostTargetFormDescriptor::PosixAbsolute(build_host_target_spec(
        HostTargetSpecOverrides::default(),
    ));
    let win_host = HostTargetFormDescriptor::WindowsAbsolute(build_host_target_spec(
        HostTargetSpecOverrides {
            architecture: Some(HostArchitectureIdentifier::Aarch64),
            permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
        },
    ));
    let slot_spec = build_store_root_slot_spec(StoreRootSlotSpecConstructorParamsOverrides {
        path_syntax: Some(PathSyntaxKind::PosixAbsolute),
        permission_scope: Some(PrincipalPermissionScope::HolderUserExclusive),
        max_path_bytes: Some(MIN_STORE_ROOT_PATH_BYTES),
    });
    let cfg_form = StoreRootFormDescriptor::for_kind(build_store_root_form_descriptor_params(
        StoreRootFormDescriptorParamsOverrides {
            store_root_kind: Some(StoreRootKind::Config),
            spec: Some(slot_spec),
        },
    ));
    let tmp_form = StoreRootFormDescriptor::for_kind(build_store_root_form_descriptor_params(
        StoreRootFormDescriptorParamsOverrides {
            store_root_kind: Some(StoreRootKind::Temporary),
            spec: Some(slot_spec),
        },
    ));
    let layout = (
        PlatformPathsFailedCapability::StoreRootDirectoryLayout,
        PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
    );
    let holder = (
        PlatformPathsFailedCapability::HolderPrincipalScope,
        PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
    );
    let idem = (
        PlatformPathsFailedCapability::ExecutionIdempotencyGuard,
        PlatformPathsRecoveryAction::InspectExecutionStateWithFreshKey,
    );
    let adapter = (
        PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
        PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
    );

    let cases = vec![
        (
            PlatformPathsPortProductError::Declaration(
                PlatformPathsDeclarationError::UnknownIdentifierName {
                    domain: PlatformPathsDeclarationDomain::PathSyntax,
                },
            ),
            true,
            None,
            layout,
        ),
        (
            PlatformPathsPortProductError::DeploymentIdentity(
                DeploymentIdentityError::EmptyProductEncoding,
            ),
            true,
            None,
            holder,
        ),
        (
            PlatformPathsPortProductError::SecretWrapper(SecretWrapperError::EmptyDigestKey),
            true,
            None,
            layout,
        ),
        (
            PlatformPathsPortProductError::IdempotencyPrimitive(
                IdempotencyPrimitiveError::SecretWrapper(SecretWrapperError::EmptyDigestKey),
            ),
            true,
            None,
            idem,
        ),
        (
            PlatformPathsPortProductError::UnrecognizedIdentifierName {
                domain: PlatformPathsPortDomain::PortDomain,
            },
            false,
            None,
            layout,
        ),
        (
            PlatformPathsPortProductError::OutOfRangeWireCode {
                domain: PlatformPathsPortDomain::ProductEncodingVersion,
                wire_code: 9,
            },
            false,
            None,
            layout,
        ),
        (
            PlatformPathsPortProductError::EmptyProductEncoding,
            false,
            None,
            layout,
        ),
        (
            PlatformPathsPortProductError::ProductEncodingExceedsMaximum {
                actual_bytes: 5000,
                max_bytes: 4105,
            },
            false,
            None,
            layout,
        ),
        (
            PlatformPathsPortProductError::UnsupportedProductEncodingVersion { wire_code: 4 },
            false,
            None,
            layout,
        ),
        (
            PlatformPathsPortProductError::DigestContextExceedsMaximum {
                actual_bytes: 40000,
                max_bytes: 32768,
            },
            false,
            None,
            layout,
        ),
        (
            PlatformPathsPortProductError::DigestTranscriptLengthOverflow {
                context_bytes: 10,
                payload_bytes: usize::MAX,
            },
            false,
            None,
            layout,
        ),
        (
            PlatformPathsPortProductError::InvalidHostTargetEncodingLength {
                actual_bytes: 2,
                expected_bytes: 4,
            },
            false,
            None,
            adapter,
        ),
        (
            PlatformPathsPortProductError::EncodedHostTargetDescriptorMismatch {
                expected_form: posix_host,
                decoded_form: win_host,
            },
            false,
            None,
            adapter,
        ),
        (
            PlatformPathsPortProductError::TruncatedStoreRootHeader {
                actual_bytes: 3,
                min_header_bytes: 9,
            },
            false,
            None,
            layout,
        ),
        (
            PlatformPathsPortProductError::StoreRootPayloadLengthMismatch {
                declared_path_bytes: 12,
                actual_payload_bytes: 4,
            },
            false,
            None,
            layout,
        ),
        (
            PlatformPathsPortProductError::InvalidStoreRootUtf8 {
                store_root_kind: StoreRootKind::PlaintextCas,
            },
            false,
            Some(StoreRootKind::PlaintextCas),
            layout,
        ),
        (
            PlatformPathsPortProductError::EmptyStoreRootPath {
                store_root_kind: StoreRootKind::CiphertextStore,
            },
            false,
            Some(StoreRootKind::CiphertextStore),
            layout,
        ),
        (
            PlatformPathsPortProductError::StoreRootPathExceedsByteLimit {
                store_root_kind: StoreRootKind::JobStore,
                actual_bytes: 600,
                max_path_bytes: 512,
            },
            false,
            Some(StoreRootKind::JobStore),
            layout,
        ),
        (
            PlatformPathsPortProductError::InvalidStoreRootPathSyntax {
                store_root_kind: StoreRootKind::LogsAndMetrics,
                expected_syntax: PathSyntaxKind::WindowsAbsolute,
            },
            false,
            Some(StoreRootKind::LogsAndMetrics),
            layout,
        ),
        (
            PlatformPathsPortProductError::EncodedStoreRootPrincipalFormMismatch {
                store_root_kind: StoreRootKind::Temporary,
                expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                decoded_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            false,
            Some(StoreRootKind::Temporary),
            holder,
        ),
        (
            PlatformPathsPortProductError::EncodedStoreRootDescriptorMismatch {
                expected_form: tmp_form,
                decoded_form: cfg_form,
            },
            false,
            Some(StoreRootKind::Temporary),
            layout,
        ),
        (
            PlatformPathsPortProductError::MissingDiscoveredStoreRoot {
                missing_root: StoreRootKind::Config,
            },
            false,
            Some(StoreRootKind::Config),
            layout,
        ),
        (
            PlatformPathsPortProductError::DiscoveredOutputFormsMismatch,
            false,
            None,
            layout,
        ),
        (
            PlatformPathsPortProductError::CoincidingStoreRootDirectories {
                left_root: StoreRootKind::Config,
                right_root: StoreRootKind::JobStore,
            },
            false,
            Some(StoreRootKind::Config),
            layout,
        ),
        (
            PlatformPathsPortProductError::UnadmittedExecutionScope {
                scope_kind: ExecutionIdempotencyScopeKind::SagaFinalizer,
            },
            false,
            None,
            idem,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(err, has_source, root, (cap, rec))| {
            let rendered = err.to_string();
            let actual_source = err.source().is_some();
            let expected_err = err.clone();
            let family_err = err.into_platform_paths_error(params);
            (
                rendered,
                actual_source,
                has_source,
                expected_err,
                family_err,
                root,
                cap,
                rec,
            )
        })
        .collect();

    // Assert
    for (rendered, actual_source, has_source, expected_err, family_err, root, cap, rec) in results {
        assert!(!rendered.is_empty());
        assert_eq!(actual_source, has_source);
        let expected_family_err =
            build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
                disposition: Some(PlatformPathsDisposition::ValueRefusal),
                context: Some(build_platform_paths_failure_context(
                    PlatformPathsFailureContextOverrides {
                        execution_key: Some(params.execution_key),
                        member: Some(params.member),
                        principal_form: Some(params.principal_form),
                        store_root: Some(root),
                        failed_capability: Some(cap),
                        recovery_action: Some(rec),
                    },
                )),
                cause: Some(PlatformPathsErrorCause::MemberSource(Box::new(
                    expected_err.clone(),
                ))),
                unconsumed_single_use_inputs: Some(Vec::new()),
            });
        assert_eq!(family_err, expected_family_err);
        assert_eq!(
            family_err.downcast_member_source::<PlatformPathsPortProductError>(),
            Some(&expected_err)
        );
        assert!(family_err.into_unconsumed_single_use_inputs().is_empty());
    }
} // product_error_non_mismatch_variants_box_as_opaque_member_sources_with_display_and_source

struct ObjectSafeTestPort;

impl IPlatformPathsPort for ObjectSafeTestPort {
    fn discover<'a>(
        &'a self,
        _params: PlatformPathsPortParams,
        _payload: PlatformPathsPortPayload,
    ) -> PlatformPathsCallFuture<'a> {
        Box::pin(async { Ok(build_discovered_platform_paths(Default::default())) })
    }
}

/// Covers: SI-03, SI-05, ST-02, BRANCH-DISCOVERED-PATHS-VALID-AND-INSPECT, BRANCH-HOST-TARGET-DECODE-VALID
/// Contract: IPlatformPathsPort is dynamically dispatchable across &dyn, Box<dyn>, and Arc<dyn> returning a Send PlatformPathsCallFuture, and build_platform_paths_product_regression_case verifies cleanly.
/// Arrange: local test implementer ObjectSafeTestPort wrapped as &dyn, Box<dyn>, and Arc<dyn>, plus a built regression case and cleared ProductErrorToFamilyErrorParams overrides.
/// Act: coerce ObjectSafeTestPort across all three trait-object forms, create Send PlatformPathsCallFuture values, and verify the regression case.
/// Assert: dyn coercions and Send-future bounds compile cleanly, regression case verification returns Ok(()), and cleared optional params equal all-None fields.
#[test]
fn platform_paths_port_trait_is_dyn_compatible_and_regression_builder_verifies()
-> Result<(), PlatformPathsPortProductError> {
    // Arrange
    fn assert_send_future<F: std::future::Future + Send>(_f: &F) {}
    let concrete = ObjectSafeTestPort;
    let borrowed: &dyn IPlatformPathsPort = &concrete;
    let boxed: Box<dyn IPlatformPathsPort> = Box::new(ObjectSafeTestPort);
    let arced: Arc<dyn IPlatformPathsPort> = Arc::new(ObjectSafeTestPort);
    let params = build_platform_paths_port_params(Default::default());
    let payload = build_platform_paths_port_payload(Default::default());
    let reg =
        build_platform_paths_product_regression_case(PlatformPathsProductRegressionCaseOverrides {
            sample: Some(PlatformPathsProductRegressionSample::ValidHostTarget(
                build_host_target_product(HostTargetProductConstructorParamsOverrides::default()),
            )),
        });

    // Act
    let fut1 = borrowed.discover(params, payload.clone());
    let fut2 = boxed.discover(params, payload.clone());
    let fut3 = arced.discover(params, payload);
    let reg_result = reg.verify();
    let cleared =
        build_product_error_to_family_error_params(ProductErrorToFamilyErrorParamsOverrides {
            execution_key: Some(None),
            member: Some(None),
            principal_form: Some(None),
        });

    // Assert
    assert_send_future(&fut1);
    assert_send_future(&fut2);
    assert_send_future(&fut3);
    assert_eq!(reg_result, Ok(()));
    assert_eq!(
        cleared,
        ProductErrorToFamilyErrorParams {
            execution_key: None,
            member: None,
            principal_form: None,
        }
    );
    Ok(())
} // platform_paths_port_trait_is_dyn_compatible_and_regression_builder_verifies
