//! Persisted product-form regression fixtures and replay verifier for [`super`], replayed ahead of seeded `proptest` generation.

#![allow(clippy::expect_used)]

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpec,
    MAX_STORE_ROOT_PATH_BYTES, MIN_STORE_ROOT_PATH_BYTES, PathSyntaxKind, PlatformPathsOutputForms,
    PrincipalPermissionScope, StoreRootFormDescriptor, StoreRootFormDescriptorParams,
    StoreRootKind, StoreRootPathByteLimit, StoreRootSlotSpec, UniformOutputFormsParams,
    ValidatedStoreRootSlotSpecParams,
};

use super::interface::{
    DiscoveredPlatformPaths, DiscoveredPlatformPathsReceiptParams, HostTargetProduct,
    HostTargetProductConstructorParams, HostTargetReceiptParams, MAX_STORE_ROOT_V1_ENCODED_BYTES,
    PlatformPathsDiscoveryInput, PlatformPathsDiscoveryInputReceiptParams,
    PlatformPathsPortProductError, PlatformPathsProductEncodingVersion, StoreRootDirectoryProduct,
    StoreRootDirectoryProductConstructorParams, StoreRootDirectoryView, StoreRootReceiptParams,
};
use super::mock::{
    HostTargetProductConstructorParamsOverrides,
    StoreRootDirectoryProductConstructorParamsOverrides, StoreRootDirectoryViewOverrides,
    build_host_target_product, build_store_root_directory_product, build_store_root_directory_view,
};
use super::mock_bundles::{
    DiscoveredPlatformPathsConstructorParamsOverrides, PlatformPathsDiscoveryInputOverrides,
    build_discovered_platform_paths, build_platform_paths_discovery_input,
};
use super::mock_malformed::{
    RawStoreRootFrameParams, encode_raw_store_root_frame, raw_host_target_product,
    raw_store_root_product,
};

/// Closed boundary-product sample carried inside [`PlatformPathsProductRegressionCase`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PlatformPathsProductRegressionSample {
    /// Valid [`HostTargetProduct`] expected to decode and deterministically re-encode identically.
    ValidHostTarget(HostTargetProduct),
    /// Malformed [`HostTargetProduct`] expected to fail [`HostTargetProduct::decode_receipt`].
    MalformedHostTarget(HostTargetProduct),
    /// Valid [`StoreRootDirectoryProduct`] expected to decode and deterministically re-encode identically.
    ValidStoreRoot {
        /// Valid store-root boundary product under test.
        product: StoreRootDirectoryProduct,
        /// Expected inherited holder [`PrincipalIdFormDescriptor`].
        holder_principal_form: PrincipalIdFormDescriptor,
    },
    /// Malformed [`StoreRootDirectoryProduct`] expected to fail [`StoreRootDirectoryProduct::decode_receipt`].
    MalformedStoreRoot {
        /// Malformed store-root boundary product under test.
        product: StoreRootDirectoryProduct,
        /// Expected inherited holder [`PrincipalIdFormDescriptor`].
        holder_principal_form: PrincipalIdFormDescriptor,
    },
    /// Valid six-root [`DiscoveredPlatformPaths`] bundle expected to pass [`DiscoveredPlatformPaths::decode_receipt`].
    ValidDiscoveredPaths(Box<DiscoveredPlatformPaths>),
    /// Valid [`PlatformPathsDiscoveryInput`] expected to pass [`PlatformPathsDiscoveryInput::decode_receipt`].
    ValidDiscoveryInput(PlatformPathsDiscoveryInput),
}

/// Persisted product-form regression fixture replayed before seeded `proptest` generation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PlatformPathsProductRegressionCase {
    /// Boundary-product fixture verified by [`PlatformPathsProductRegressionCase::verify`].
    pub sample: PlatformPathsProductRegressionSample,
}

/// Optional field overrides for [`build_platform_paths_product_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PlatformPathsProductRegressionCaseOverrides {
    /// Optional replacement [`PlatformPathsProductRegressionSample`].
    pub sample: Option<PlatformPathsProductRegressionSample>,
}

/// Builds a valid [`PlatformPathsProductRegressionCase`] defaulting to a valid [`HostTargetProduct`] round-trip fixture.
#[must_use]
pub fn build_platform_paths_product_regression_case(
    overrides: PlatformPathsProductRegressionCaseOverrides,
) -> PlatformPathsProductRegressionCase {
    PlatformPathsProductRegressionCase {
        sample: overrides.sample.unwrap_or_else(|| {
            PlatformPathsProductRegressionSample::ValidHostTarget(build_host_target_product(
                HostTargetProductConstructorParamsOverrides::default(),
            ))
        }),
    }
}

impl PlatformPathsProductRegressionCase {
    /// Replays this persisted regression case against its owning receipt decoder and encoder.
    pub fn verify(&self) -> Result<(), PlatformPathsPortProductError> {
        match &self.sample {
            PlatformPathsProductRegressionSample::ValidHostTarget(product) => {
                let form_descriptor = product.form_descriptor();
                let view = product.decode_receipt(HostTargetReceiptParams {
                    accepted_form: form_descriptor,
                })?;
                let reencoded = HostTargetProduct::try_new(HostTargetProductConstructorParams {
                    form_descriptor,
                    view,
                })?;
                if reencoded != *product {
                    return Err(
                        PlatformPathsPortProductError::EncodedHostTargetDescriptorMismatch {
                            expected_form: form_descriptor,
                            decoded_form: reencoded.form_descriptor(),
                        },
                    );
                }
                Ok(())
            }
            PlatformPathsProductRegressionSample::MalformedHostTarget(product) => {
                let form_descriptor = product.form_descriptor();
                match product.decode_receipt(HostTargetReceiptParams {
                    accepted_form: form_descriptor,
                }) {
                    Err(_) => Ok(()),
                    Ok(view) => Err(
                        PlatformPathsPortProductError::EncodedHostTargetDescriptorMismatch {
                            expected_form: form_descriptor,
                            decoded_form: view.form_descriptor(),
                        },
                    ),
                }
            }
            PlatformPathsProductRegressionSample::ValidStoreRoot {
                product,
                holder_principal_form,
            } => {
                let form_descriptor = product.form_descriptor();
                let view = product.decode_receipt(StoreRootReceiptParams {
                    accepted_form: form_descriptor,
                    expected_holder_principal_form: *holder_principal_form,
                })?;
                let reencoded = StoreRootDirectoryProduct::try_new(
                    StoreRootDirectoryProductConstructorParams {
                        form_descriptor,
                        view,
                    },
                )?;
                if reencoded != *product {
                    return Err(
                        PlatformPathsPortProductError::EncodedStoreRootDescriptorMismatch {
                            expected_form: form_descriptor,
                            decoded_form: reencoded.form_descriptor(),
                        },
                    );
                }
                Ok(())
            }
            PlatformPathsProductRegressionSample::MalformedStoreRoot {
                product,
                holder_principal_form,
            } => {
                let form_descriptor = product.form_descriptor();
                match product.decode_receipt(StoreRootReceiptParams {
                    accepted_form: form_descriptor,
                    expected_holder_principal_form: *holder_principal_form,
                }) {
                    Err(_) => Ok(()),
                    Ok(view) => Err(
                        PlatformPathsPortProductError::EncodedStoreRootDescriptorMismatch {
                            expected_form: form_descriptor,
                            decoded_form: view.form_descriptor(),
                        },
                    ),
                }
            }
            PlatformPathsProductRegressionSample::ValidDiscoveredPaths(paths) => {
                let _view = paths.decode_receipt(DiscoveredPlatformPathsReceiptParams {
                    expected_output_forms: paths.output_forms().clone(),
                })?;
                Ok(())
            }
            PlatformPathsProductRegressionSample::ValidDiscoveryInput(input) => {
                let _view = input.decode_receipt(PlatformPathsDiscoveryInputReceiptParams {
                    accepted_forms: input.input_forms(),
                })?;
                Ok(())
            }
        }
    }
}

/// Returns the deterministic in-package persisted regression fixtures covering boundary valid and malformed encodings across [`super`].
#[must_use]
pub fn persisted_platform_paths_product_regressions() -> Vec<PlatformPathsProductRegressionCase> {
    let v1 = PlatformPathsProductEncodingVersion::V1.wire_code();
    let posix_host_form = HostTargetFormDescriptor::PosixAbsolute(HostTargetSpec {
        architecture: HostArchitectureIdentifier::X86_64,
        permission_scope: PrincipalPermissionScope::HolderUserExclusive,
    });
    let windows_host_form = HostTargetFormDescriptor::WindowsAbsolute(HostTargetSpec {
        architecture: HostArchitectureIdentifier::Aarch64,
        permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
    });

    let posix_min_spec = StoreRootSlotSpec::from_validated(ValidatedStoreRootSlotSpecParams {
        path_syntax: PathSyntaxKind::PosixAbsolute,
        permission_scope: PrincipalPermissionScope::HolderUserExclusive,
        path_byte_limit: StoreRootPathByteLimit::min_limit(),
    });
    let windows_max_spec = StoreRootSlotSpec::from_validated(ValidatedStoreRootSlotSpecParams {
        path_syntax: PathSyntaxKind::WindowsAbsolute,
        permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
        path_byte_limit: StoreRootPathByteLimit::max_limit(),
    });
    let posix_config_form = StoreRootFormDescriptor::for_kind(StoreRootFormDescriptorParams {
        store_root_kind: StoreRootKind::Config,
        spec: posix_min_spec,
    });
    let windows_unc_form = StoreRootFormDescriptor::for_kind(StoreRootFormDescriptorParams {
        store_root_kind: StoreRootKind::Temporary,
        spec: windows_max_spec,
    });

    let posix_valid_root =
        build_store_root_directory_product(StoreRootDirectoryProductConstructorParamsOverrides {
            form_descriptor: Some(posix_config_form),
            view: Some(build_store_root_directory_view(
                StoreRootDirectoryViewOverrides {
                    store_root_kind: Some(StoreRootKind::Config),
                    holder_principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                    path_syntax: Some(PathSyntaxKind::PosixAbsolute),
                    permission_scope: Some(PrincipalPermissionScope::HolderUserExclusive),
                    path_byte_limit: Some(StoreRootPathByteLimit::min_limit()),
                    directory_path: Some("/a".to_owned()),
                },
            )),
        });
    let windows_unc_root =
        StoreRootDirectoryProduct::try_new(StoreRootDirectoryProductConstructorParams {
            form_descriptor: windows_unc_form,
            view: StoreRootDirectoryView {
                store_root_kind: StoreRootKind::Temporary,
                holder_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                path_syntax: PathSyntaxKind::WindowsAbsolute,
                permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
                path_byte_limit: StoreRootPathByteLimit::max_limit(),
                directory_path: "\\\\filesrv\\ctshare\\tmp".to_owned(),
            },
        })
        .expect("valid UNC store-root regression fixture encodes cleanly");

    let posix_min_bundle =
        build_discovered_platform_paths(DiscoveredPlatformPathsConstructorParamsOverrides {
            output_forms: Some(PlatformPathsOutputForms::from_uniform_slot_spec(
                UniformOutputFormsParams {
                    holder_principal: PrincipalIdFormDescriptor::EvmBytes20,
                    slot_spec: posix_min_spec,
                },
            )),
            store_roots: None,
        });
    let windows_max_bundle =
        build_discovered_platform_paths(DiscoveredPlatformPathsConstructorParamsOverrides {
            output_forms: Some(PlatformPathsOutputForms::from_uniform_slot_spec(
                UniformOutputFormsParams {
                    holder_principal: PrincipalIdFormDescriptor::ProtocolBytes64,
                    slot_spec: windows_max_spec,
                },
            )),
            store_roots: None,
        });

    let malformed_store_root_device_ns = encode_raw_store_root_frame(RawStoreRootFrameParams {
        version_wire: v1,
        root_wire: StoreRootKind::Temporary.wire_code(),
        principal_wire: PrincipalIdFormDescriptor::ProtocolBytes64.wire_code(),
        syntax_wire: PathSyntaxKind::WindowsAbsolute.wire_code(),
        scope_wire: PrincipalPermissionScope::ServicePrincipalExclusive.wire_code(),
        max_path_bytes: MAX_STORE_ROOT_PATH_BYTES,
        declared_path_bytes: 11_u16,
        payload: b"\\\\.\\pipe\\ct",
    });
    let malformed_store_root_posix_dotdot = encode_raw_store_root_frame(RawStoreRootFrameParams {
        version_wire: v1,
        root_wire: StoreRootKind::Config.wire_code(),
        principal_wire: PrincipalIdFormDescriptor::EvmBytes20.wire_code(),
        syntax_wire: PathSyntaxKind::PosixAbsolute.wire_code(),
        scope_wire: PrincipalPermissionScope::HolderUserExclusive.wire_code(),
        max_path_bytes: MIN_STORE_ROOT_PATH_BYTES,
        declared_path_bytes: 6_u16,
        payload: b"/ct/..",
    });

    vec![
        PlatformPathsProductRegressionCase {
            sample: PlatformPathsProductRegressionSample::ValidHostTarget(
                build_host_target_product(HostTargetProductConstructorParamsOverrides {
                    form_descriptor: Some(posix_host_form),
                    view: None,
                }),
            ),
        },
        PlatformPathsProductRegressionCase {
            sample: PlatformPathsProductRegressionSample::ValidHostTarget(
                build_host_target_product(HostTargetProductConstructorParamsOverrides {
                    form_descriptor: Some(windows_host_form),
                    view: None,
                }),
            ),
        },
        PlatformPathsProductRegressionCase {
            sample: PlatformPathsProductRegressionSample::MalformedHostTarget(
                raw_host_target_product(posix_host_form, Vec::new()),
            ),
        },
        PlatformPathsProductRegressionCase {
            sample: PlatformPathsProductRegressionSample::MalformedHostTarget(
                raw_host_target_product(posix_host_form, vec![0_u8, 1_u8, 1_u8, 1_u8]),
            ),
        },
        PlatformPathsProductRegressionCase {
            sample: PlatformPathsProductRegressionSample::ValidStoreRoot {
                product: posix_valid_root,
                holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        },
        PlatformPathsProductRegressionCase {
            sample: PlatformPathsProductRegressionSample::ValidStoreRoot {
                product: windows_unc_root,
                holder_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        },
        PlatformPathsProductRegressionCase {
            sample: PlatformPathsProductRegressionSample::MalformedStoreRoot {
                product: raw_store_root_product(
                    posix_config_form,
                    vec![v1; MAX_STORE_ROOT_V1_ENCODED_BYTES.saturating_add(1)],
                ),
                holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        },
        PlatformPathsProductRegressionCase {
            sample: PlatformPathsProductRegressionSample::MalformedStoreRoot {
                product: raw_store_root_product(
                    posix_config_form,
                    malformed_store_root_posix_dotdot,
                ),
                holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        },
        PlatformPathsProductRegressionCase {
            sample: PlatformPathsProductRegressionSample::MalformedStoreRoot {
                product: raw_store_root_product(windows_unc_form, malformed_store_root_device_ns),
                holder_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        },
        PlatformPathsProductRegressionCase {
            sample: PlatformPathsProductRegressionSample::ValidDiscoveredPaths(Box::new(
                posix_min_bundle,
            )),
        },
        PlatformPathsProductRegressionCase {
            sample: PlatformPathsProductRegressionSample::ValidDiscoveredPaths(Box::new(
                windows_max_bundle,
            )),
        },
        PlatformPathsProductRegressionCase {
            sample: PlatformPathsProductRegressionSample::ValidDiscoveryInput(
                build_platform_paths_discovery_input(
                    PlatformPathsDiscoveryInputOverrides::default(),
                ),
            ),
        },
    ]
}
