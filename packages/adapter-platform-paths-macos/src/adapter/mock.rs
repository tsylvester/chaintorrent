//! Reusable `test-support` builders (`*Overrides` and `build_*`) and deterministic port-contract fixture wiring for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicU8;

use platform_paths_port::declaration::{
    MIN_DISCOVERY_DEADLINE_MILLIS, PlatformPathsCallBoundsConstructorParams,
    PlatformPathsTransientFailureClass, StoreRootKind,
};
use platform_paths_port::port::IPlatformPathsPort;
use platform_paths_port::port_substitute::{
    PlatformPathsOuterRefusalFixtureMap, PlatformPathsOuterRefusalScenario,
    PlatformPathsPortContractDeps,
};

use crate::error::{MacosDirectorySourceKind, MacosPlatformPathsError};
use crate::settings::{
    MacosPlatformPathsSettings, MacosPlatformPathsSettingsConstructorParamsOverrides,
    build_macos_platform_paths_settings,
};

use super::interface::{
    MacosHostDirectoryProbe, MacosPlatformPathsAdapter, ValidatedMacosPlatformPathsAdapterParams,
};

const DETERMINISTIC_MACOS_HOME_DIR: &str = "/Users/ct-holder";
const DETERMINISTIC_MACOS_TMP_DIR: &str = "/private/var/folders/ct/T";

/// Optional field overrides for [`build_validated_macos_platform_paths_adapter_params`], [`build_macos_platform_paths_adapter`], and [`build_macos_platform_paths_port_contract_deps`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedMacosPlatformPathsAdapterParamsOverrides {
    /// Optional replacement pre-fold validated [`MacosPlatformPathsSettings`].
    pub settings: Option<MacosPlatformPathsSettings>,
}

/// Builds valid [`ValidatedMacosPlatformPathsAdapterParams`] defaulting to declared macOS operational settings from [`crate::settings`].
#[must_use]
pub fn build_validated_macos_platform_paths_adapter_params(
    overrides: ValidatedMacosPlatformPathsAdapterParamsOverrides,
) -> ValidatedMacosPlatformPathsAdapterParams {
    ValidatedMacosPlatformPathsAdapterParams {
        settings: overrides.settings.unwrap_or_else(|| {
            build_macos_platform_paths_settings(
                MacosPlatformPathsSettingsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Builds a deterministic healthy [`MacosPlatformPathsAdapter`] runnable on any CI host OS (`Linux`, `macOS`, `Windows`) for producer and consumer contract sweeps (`SI-03`, `SI-05`, `ST-02`).
#[must_use]
pub fn build_macos_platform_paths_adapter(
    overrides: ValidatedMacosPlatformPathsAdapterParamsOverrides,
) -> MacosPlatformPathsAdapter {
    let params = build_validated_macos_platform_paths_adapter_params(overrides);
    MacosPlatformPathsAdapter::from_validated_with_probe(
        params,
        MacosHostDirectoryProbe::DeterministicHealthy {
            home_dir: DETERMINISTIC_MACOS_HOME_DIR.to_owned(),
            tmp_dir: Some(DETERMINISTIC_MACOS_TMP_DIR.to_owned()),
        },
    )
}

/// Builds a complete deterministic [`PlatformPathsPortContractDeps`] wiring a healthy [`MacosPlatformPathsAdapter`], all six [`PlatformPathsOuterRefusalScenario::ALL`] adapter fixtures, and a retry-recovering [`MacosPlatformPathsAdapter`] (`SI-03`, `SI-05`, `ST-02`).
#[must_use]
pub fn build_macos_platform_paths_port_contract_deps(
    overrides: ValidatedMacosPlatformPathsAdapterParamsOverrides,
) -> PlatformPathsPortContractDeps {
    let base_params = build_validated_macos_platform_paths_adapter_params(overrides);
    let healthy_member = MacosPlatformPathsAdapter::from_validated_with_probe(
        base_params.clone(),
        MacosHostDirectoryProbe::DeterministicHealthy {
            home_dir: DETERMINISTIC_MACOS_HOME_DIR.to_owned(),
            tmp_dir: Some(DETERMINISTIC_MACOS_TMP_DIR.to_owned()),
        },
    )
    .into_registered_member();

    let deadline_params = ValidatedMacosPlatformPathsAdapterParams {
        settings: build_macos_platform_paths_settings(
            MacosPlatformPathsSettingsConstructorParamsOverrides {
                max_path_bytes: Some(base_params.settings.max_path_bytes()),
                call_bounds: Some(PlatformPathsCallBoundsConstructorParams {
                    deadline_millis: MIN_DISCOVERY_DEADLINE_MILLIS,
                    max_retry_attempts: 0,
                    retry_base_backoff_millis: 0,
                    retryable_transient_failures: BTreeSet::new(),
                }),
                ..MacosPlatformPathsSettingsConstructorParamsOverrides::default()
            },
        ),
    };

    let mut refusal_fixtures: PlatformPathsOuterRefusalFixtureMap = BTreeMap::new();
    for scenario in PlatformPathsOuterRefusalScenario::ALL {
        let fixture: std::sync::Arc<dyn IPlatformPathsPort> = match scenario {
            PlatformPathsOuterRefusalScenario::HostPlatformUnsupported => {
                MacosPlatformPathsAdapter::from_validated_with_probe(
                    base_params.clone(),
                    MacosHostDirectoryProbe::StaticError(
                        MacosPlatformPathsError::UnsupportedHostOperatingSystem,
                    ),
                )
                .into_port_arc()
            }
            PlatformPathsOuterRefusalScenario::PrincipalProfileInaccessible => {
                MacosPlatformPathsAdapter::from_validated_with_probe(
                    base_params.clone(),
                    MacosHostDirectoryProbe::NonExclusiveScope {
                        store_root: StoreRootKind::Config,
                    },
                )
                .into_port_arc()
            }
            PlatformPathsOuterRefusalScenario::HostEnvironmentRootInvalid => {
                MacosPlatformPathsAdapter::from_validated_with_probe(
                    base_params.clone(),
                    MacosHostDirectoryProbe::OversizedRoot {
                        store_root: StoreRootKind::Config,
                    },
                )
                .into_port_arc()
            }
            PlatformPathsOuterRefusalScenario::CoincidingOrMalformedHostRoots => {
                MacosPlatformPathsAdapter::from_validated_with_probe(
                    base_params.clone(),
                    MacosHostDirectoryProbe::CoincidingBaseDirs,
                )
                .into_port_arc()
            }
            PlatformPathsOuterRefusalScenario::DiscoveryDeadlineElapsed => {
                MacosPlatformPathsAdapter::from_validated_with_probe(
                    deadline_params.clone(),
                    MacosHostDirectoryProbe::PendingForever {
                        source: MacosDirectorySourceKind::HomeEnvironment,
                    },
                )
                .into_port_arc()
            }
            PlatformPathsOuterRefusalScenario::OsDirectoryApiUnavailable => {
                MacosPlatformPathsAdapter::from_validated_with_probe(
                    base_params.clone(),
                    MacosHostDirectoryProbe::MissingBaseDir {
                        source: MacosDirectorySourceKind::ApplicationSupportDirectory,
                    },
                )
                .into_port_arc()
            }
        };
        refusal_fixtures.insert(scenario, fixture);
    }

    let retry_params = if base_params.settings.call_bounds().max_retry_attempts() > 0
        && !base_params
            .settings
            .call_bounds()
            .retryable_transient_failures()
            .is_empty()
    {
        base_params
    } else {
        build_validated_macos_platform_paths_adapter_params(
            ValidatedMacosPlatformPathsAdapterParamsOverrides::default(),
        )
    };
    let retry_class = retry_params
        .settings
        .call_bounds()
        .retryable_transient_failures()
        .iter()
        .next()
        .copied()
        .unwrap_or(PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy);
    let transient_recovery_port = MacosPlatformPathsAdapter::from_validated_with_probe(
        retry_params,
        MacosHostDirectoryProbe::TransientCountdown {
            source: MacosDirectorySourceKind::HomeEnvironment,
            failure_class: retry_class,
            remaining_failures: AtomicU8::new(1),
            home_dir: DETERMINISTIC_MACOS_HOME_DIR.to_owned(),
            tmp_dir: Some(DETERMINISTIC_MACOS_TMP_DIR.to_owned()),
        },
    )
    .into_port_arc();

    PlatformPathsPortContractDeps {
        healthy_member,
        refusal_fixtures,
        transient_recovery_port: Some(transient_recovery_port),
    }
}
