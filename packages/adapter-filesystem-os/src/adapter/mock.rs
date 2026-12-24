//! Reusable `test-support` owned-object builders for [`super`].

#![allow(clippy::expect_used)]

use std::path::PathBuf;

use filesystem_port::declaration::FilesystemDeclaration;

use crate::declaration::{
    DeclareOsFilesystemDeps, DeclareOsFilesystemParams, DeclareOsFilesystemPayload,
    declare_os_filesystem,
};
use crate::settings::{
    OsFilesystemSettings, OsFilesystemSettingsOverrides, build_os_filesystem_settings,
};

use super::interface::{
    OsFilesystemAdapter, OsFilesystemAdapterConstructorParams,
    OsFilesystemContractFixtureController, OsFilesystemContractFixtureControllerParams,
    OsFilesystemContractSubjectFactory, OsFilesystemContractSubjectFactoryParams,
};

#[cfg(windows)]
const DEFAULT_CONTRACT_FACTORY_BASE_ROOT: &str = r"C:\chaintorrent-test\os-filesystem-contract";

#[cfg(not(windows))]
const DEFAULT_CONTRACT_FACTORY_BASE_ROOT: &str =
    "/var/lib/chaintorrent-test/os-filesystem-contract";

/// Optional field overrides for [`build_os_filesystem_adapter_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OsFilesystemAdapterConstructorParamsOverrides {
    /// Optional replacement validated [`OsFilesystemSettings`].
    pub settings: Option<OsFilesystemSettings>,
    /// Optional replacement least-authority [`FilesystemDeclaration`].
    pub declaration: Option<FilesystemDeclaration>,
}

/// Builds a valid [`OsFilesystemAdapterConstructorParams`] defaulting settings via [`build_os_filesystem_settings`] and declaration via [`declare_os_filesystem`].
#[must_use]
pub fn build_os_filesystem_adapter_constructor_params(
    overrides: OsFilesystemAdapterConstructorParamsOverrides,
) -> OsFilesystemAdapterConstructorParams {
    let settings = overrides
        .settings
        .unwrap_or_else(|| build_os_filesystem_settings(OsFilesystemSettingsOverrides::default()));
    let declaration = overrides.declaration.unwrap_or_else(|| {
        declare_os_filesystem(
            &DeclareOsFilesystemDeps {},
            DeclareOsFilesystemParams {},
            DeclareOsFilesystemPayload {
                settings: settings.clone(),
            },
        )
        .expect("default OsFilesystemSettings must produce a valid FilesystemDeclaration")
    });
    OsFilesystemAdapterConstructorParams {
        settings,
        declaration,
    }
}

/// Optional field overrides for [`build_os_filesystem_adapter`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OsFilesystemAdapterOverrides {
    /// Optional replacement validated [`OsFilesystemSettings`].
    pub settings: Option<OsFilesystemSettings>,
    /// Optional replacement least-authority [`FilesystemDeclaration`].
    pub declaration: Option<FilesystemDeclaration>,
}

/// Builds a valid [`OsFilesystemAdapter`] exclusively through [`OsFilesystemAdapter::try_new`].
#[must_use]
pub fn build_os_filesystem_adapter(overrides: OsFilesystemAdapterOverrides) -> OsFilesystemAdapter {
    let params = build_os_filesystem_adapter_constructor_params(
        OsFilesystemAdapterConstructorParamsOverrides {
            settings: overrides.settings,
            declaration: overrides.declaration,
        },
    );
    OsFilesystemAdapter::try_new(params)
        .expect("built OsFilesystemAdapter overrides must satisfy OsFilesystemAdapter::try_new")
}

/// Optional field overrides for [`build_os_filesystem_contract_subject_factory_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OsFilesystemContractSubjectFactoryParamsOverrides {
    /// Optional replacement host-absolute base root directory (`<= MAX_CONTRACT_FACTORY_BASE_ROOT_BYTES`).
    pub base_root_directory: Option<PathBuf>,
}

/// Builds a valid [`OsFilesystemContractSubjectFactoryParams`] with a deterministic host-absolute default base root directory.
#[must_use]
pub fn build_os_filesystem_contract_subject_factory_params(
    overrides: OsFilesystemContractSubjectFactoryParamsOverrides,
) -> OsFilesystemContractSubjectFactoryParams {
    let base_root_directory = overrides
        .base_root_directory
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONTRACT_FACTORY_BASE_ROOT));
    OsFilesystemContractSubjectFactoryParams {
        base_root_directory,
    }
}

/// Optional field overrides for [`build_os_filesystem_contract_subject_factory`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OsFilesystemContractSubjectFactoryOverrides {
    /// Optional replacement host-absolute base root directory (`<= MAX_CONTRACT_FACTORY_BASE_ROOT_BYTES`).
    pub base_root_directory: Option<PathBuf>,
}

/// Builds a valid [`OsFilesystemContractSubjectFactory`] exclusively through [`OsFilesystemContractSubjectFactory::try_new`].
#[must_use]
pub fn build_os_filesystem_contract_subject_factory(
    overrides: OsFilesystemContractSubjectFactoryOverrides,
) -> OsFilesystemContractSubjectFactory {
    let params = build_os_filesystem_contract_subject_factory_params(
        OsFilesystemContractSubjectFactoryParamsOverrides {
            base_root_directory: overrides.base_root_directory,
        },
    );
    OsFilesystemContractSubjectFactory::try_new(params).expect(
        "built OsFilesystemContractSubjectFactory overrides must satisfy OsFilesystemContractSubjectFactory::try_new",
    )
}

/// Optional field overrides for [`build_os_filesystem_contract_fixture_controller_params`].
#[derive(Clone, Default)]
pub struct OsFilesystemContractFixtureControllerParamsOverrides {
    /// Optional replacement [`OsFilesystemAdapter`].
    pub adapter: Option<OsFilesystemAdapter>,
}

/// Builds a valid [`OsFilesystemContractFixtureControllerParams`] defaulting its adapter via [`build_os_filesystem_adapter`].
#[must_use]
pub fn build_os_filesystem_contract_fixture_controller_params(
    overrides: OsFilesystemContractFixtureControllerParamsOverrides,
) -> OsFilesystemContractFixtureControllerParams {
    let adapter = overrides
        .adapter
        .unwrap_or_else(|| build_os_filesystem_adapter(OsFilesystemAdapterOverrides::default()));
    OsFilesystemContractFixtureControllerParams { adapter }
}

/// Optional field overrides for [`build_os_filesystem_contract_fixture_controller`].
#[derive(Clone, Default)]
pub struct OsFilesystemContractFixtureControllerOverrides {
    /// Optional replacement [`OsFilesystemAdapter`].
    pub adapter: Option<OsFilesystemAdapter>,
}

/// Builds a valid [`OsFilesystemContractFixtureController`] exclusively through [`OsFilesystemContractFixtureController::from_adapter`].
#[must_use]
pub fn build_os_filesystem_contract_fixture_controller(
    overrides: OsFilesystemContractFixtureControllerOverrides,
) -> OsFilesystemContractFixtureController {
    let params = build_os_filesystem_contract_fixture_controller_params(
        OsFilesystemContractFixtureControllerParamsOverrides {
            adapter: overrides.adapter,
        },
    );
    OsFilesystemContractFixtureController::from_adapter(params)
}
