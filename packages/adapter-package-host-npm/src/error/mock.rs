//! Reusable `test-support` builders for [`super`] owned structs and [`NpmPackageHostError`] constructors.

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use cas_port::error::{CasErrorConstructorParamsOverrides, build_cas_error};
use hashing_port::error::{HashingErrorConstructorParamsOverrides, build_hashing_error};
use package_host_port::declaration::{PackageHostInputSlot, PackageHostOperationKind};
use storage_port::error::{StorageErrorOverrides, build_storage_error};

use super::interface::{
    LocalNpmPackageHostErrorParams, LoopbackTransportFailureKind, MisroutedSingleUseErrorParams,
    NpmPackageHostError, NpmPackageHostErrorCause, NpmPackageHostErrorParts,
    NpmPackageHostErrorRecoverySplit, NpmPackageHostLocalCause,
};

const DEFAULT_LOOPBACK_BIND_PORT: u16 = 4_873;

fn default_local_cause() -> NpmPackageHostLocalCause {
    NpmPackageHostLocalCause::LoopbackTransport {
        operation: PackageHostOperationKind::ServeLoopbackRequest,
        kind: LoopbackTransportFailureKind::BindAddressInUse,
        bind_port: DEFAULT_LOOPBACK_BIND_PORT,
    }
}

fn default_secret_single_use_wrapper() -> SingleUseWrapper {
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let form_descriptor = SingleUseFormDescriptor::AssetScoped {
        secret_form: secret.form_descriptor(),
    };
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        material: Some(SingleUseMaterial::Secret(secret)),
    })
}

/// Optional field overrides for [`build_local_npm_package_host_error_params`] and [`build_npm_package_host_error`].
#[derive(Debug, Default)]
pub struct LocalNpmPackageHostErrorParamsOverrides {
    /// Optional replacement adapter-local pre-effect cause.
    pub cause: Option<NpmPackageHostLocalCause>,
    /// Optional replacement map of misrouted move-only single-use inputs.
    pub misrouted_single_use_inputs: Option<BTreeMap<PackageHostInputSlot, SingleUseWrapper>>,
}

/// Builds valid [`LocalNpmPackageHostErrorParams`].
#[must_use]
pub fn build_local_npm_package_host_error_params(
    overrides: LocalNpmPackageHostErrorParamsOverrides,
) -> LocalNpmPackageHostErrorParams {
    LocalNpmPackageHostErrorParams {
        cause: overrides.cause.unwrap_or_else(default_local_cause),
        misrouted_single_use_inputs: overrides.misrouted_single_use_inputs.unwrap_or_default(),
    }
}

/// Builds a valid local [`NpmPackageHostError`] via [`NpmPackageHostError::from_local`].
#[must_use]
pub fn build_npm_package_host_error(
    overrides: LocalNpmPackageHostErrorParamsOverrides,
) -> NpmPackageHostError {
    NpmPackageHostError::from_local(build_local_npm_package_host_error_params(overrides))
}

/// Optional field overrides for [`build_misrouted_single_use_error_params`] and [`build_misrouted_single_use_npm_package_host_error`].
#[derive(Debug, Default)]
pub struct MisroutedSingleUseErrorParamsOverrides {
    /// Optional replacement read-only [`PackageHostInputSlot`].
    pub slot: Option<PackageHostInputSlot>,
    /// Optional replacement move-only [`SingleUseWrapper`].
    pub wrapper: Option<SingleUseWrapper>,
}

/// Builds valid [`MisroutedSingleUseErrorParams`] composing `build_secret_wrapper` and `build_single_use_wrapper`.
#[must_use]
pub fn build_misrouted_single_use_error_params(
    overrides: MisroutedSingleUseErrorParamsOverrides,
) -> MisroutedSingleUseErrorParams {
    MisroutedSingleUseErrorParams {
        slot: overrides
            .slot
            .unwrap_or(PackageHostInputSlot::LoopbackInboundRequest),
        wrapper: overrides
            .wrapper
            .unwrap_or_else(default_secret_single_use_wrapper),
    }
}

/// Builds a valid `XA-02` misrouted single-use [`NpmPackageHostError`] via [`NpmPackageHostError::from_misrouted_single_use`].
#[must_use]
pub fn build_misrouted_single_use_npm_package_host_error(
    overrides: MisroutedSingleUseErrorParamsOverrides,
) -> NpmPackageHostError {
    NpmPackageHostError::from_misrouted_single_use(build_misrouted_single_use_error_params(
        overrides,
    ))
}

/// Builds a valid inner-hashing [`NpmPackageHostError`] via [`NpmPackageHostError::from_hashing_error`].
#[must_use]
pub fn build_hashing_npm_package_host_error(
    overrides: HashingErrorConstructorParamsOverrides,
) -> NpmPackageHostError {
    NpmPackageHostError::from_hashing_error(build_hashing_error(overrides))
}

/// Builds a valid inner-storage [`NpmPackageHostError`] via [`NpmPackageHostError::from_storage_error`].
#[must_use]
pub fn build_storage_npm_package_host_error(
    overrides: StorageErrorOverrides,
) -> NpmPackageHostError {
    NpmPackageHostError::from_storage_error(build_storage_error(overrides))
}

/// Builds a valid inner-CAS [`NpmPackageHostError`] via [`NpmPackageHostError::from_cas_error`].
#[must_use]
pub fn build_cas_npm_package_host_error(
    overrides: CasErrorConstructorParamsOverrides,
) -> NpmPackageHostError {
    NpmPackageHostError::from_cas_error(build_cas_error(overrides))
}

/// Optional field overrides for [`build_npm_package_host_error_recovery_split`].
#[derive(Debug, Default)]
pub struct NpmPackageHostErrorRecoverySplitOverrides {
    /// Optional replacement intact [`NpmPackageHostError`].
    pub error: Option<NpmPackageHostError>,
    /// Optional replacement recovered map of misrouted move-only single-use inputs.
    pub misrouted_single_use_inputs: Option<BTreeMap<PackageHostInputSlot, SingleUseWrapper>>,
}

/// Builds a valid [`NpmPackageHostErrorRecoverySplit`] record.
#[must_use]
pub fn build_npm_package_host_error_recovery_split(
    overrides: NpmPackageHostErrorRecoverySplitOverrides,
) -> NpmPackageHostErrorRecoverySplit {
    NpmPackageHostErrorRecoverySplit {
        error: overrides
            .error
            .unwrap_or_else(|| build_npm_package_host_error(Default::default())),
        misrouted_single_use_inputs: overrides.misrouted_single_use_inputs.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_npm_package_host_error_parts`].
#[derive(Debug, Default)]
pub struct NpmPackageHostErrorPartsOverrides {
    /// Optional replacement uniquely owned four-arm cause.
    pub cause: Option<NpmPackageHostErrorCause>,
    /// Optional replacement map of misrouted move-only single-use inputs.
    pub misrouted_single_use_inputs: Option<BTreeMap<PackageHostInputSlot, SingleUseWrapper>>,
}

/// Builds a valid [`NpmPackageHostErrorParts`] decomposition record.
#[must_use]
pub fn build_npm_package_host_error_parts(
    overrides: NpmPackageHostErrorPartsOverrides,
) -> NpmPackageHostErrorParts {
    NpmPackageHostErrorParts {
        cause: overrides
            .cause
            .unwrap_or_else(|| NpmPackageHostErrorCause::Local(default_local_cause())),
        misrouted_single_use_inputs: overrides.misrouted_single_use_inputs.unwrap_or_default(),
    }
}
