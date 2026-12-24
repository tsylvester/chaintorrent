//! Reusable `test-support` builders for store-root paths/sets and HTTPS/loopback/service endpoint URLs in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use platform_paths_port::declaration::{PathSyntaxKind, StoreRootKind};

use crate::declaration::{
    SettingIdentifier, SettingsLoopbackPort, SettingsLoopbackPortConstructorParamsOverrides,
    build_settings_loopback_port,
};

use super::interface::{
    HttpsServiceEndpointParams, LoopbackHostKind, LoopbackHttpFromPortParams,
    UpdateStoreRootPathParams, ValidatedHttpsEndpointUrl,
    ValidatedHttpsEndpointUrlConstructorParams, ValidatedLoopbackHttpUrl,
    ValidatedLoopbackHttpUrlConstructorParams, ValidatedServiceEndpointFromKindParams,
    ValidatedServiceEndpointKind, ValidatedServiceEndpointUrl,
    ValidatedServiceEndpointUrlConstructorParams, ValidatedStoreRootPath,
    ValidatedStoreRootPathConstructorParams, ValidatedStoreRootSet,
    ValidatedStoreRootSetConstructorParams,
};

fn default_store_root_raw_path(store_root: StoreRootKind, path_syntax: PathSyntaxKind) -> String {
    let leaf = match store_root {
        StoreRootKind::Config => "config",
        StoreRootKind::PlaintextCas => "plaintext-cas",
        StoreRootKind::CiphertextStore => "ciphertext-store",
        StoreRootKind::JobStore => "job-store",
        StoreRootKind::LogsAndMetrics => "logs-and-metrics",
        StoreRootKind::Temporary => "temporary",
    };
    match path_syntax {
        PathSyntaxKind::PosixAbsolute => format!("/var/lib/chaintorrent/{leaf}"),
        PathSyntaxKind::WindowsAbsolute => format!("C:\\ChainTorrent\\{leaf}"),
    }
}

/// Optional field overrides for [`build_validated_store_root_path_constructor_params`] and [`build_validated_store_root_path`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedStoreRootPathConstructorParamsOverrides {
    /// Optional replacement `ST-02` store root.
    pub store_root: Option<StoreRootKind>,
    /// Optional replacement host path syntax.
    pub path_syntax: Option<PathSyntaxKind>,
    /// Optional replacement raw absolute path string.
    pub raw_path: Option<String>,
}

/// Builds a valid [`ValidatedStoreRootPathConstructorParams`].
#[must_use]
pub fn build_validated_store_root_path_constructor_params(
    overrides: ValidatedStoreRootPathConstructorParamsOverrides,
) -> ValidatedStoreRootPathConstructorParams {
    let store_root = overrides.store_root.unwrap_or(StoreRootKind::PlaintextCas);
    let path_syntax = overrides
        .path_syntax
        .unwrap_or(PathSyntaxKind::PosixAbsolute);
    let raw_path = overrides
        .raw_path
        .unwrap_or_else(|| default_store_root_raw_path(store_root, path_syntax));
    ValidatedStoreRootPathConstructorParams {
        store_root,
        path_syntax,
        raw_path,
    }
}

/// Builds a validated [`ValidatedStoreRootPath`] via [`ValidatedStoreRootPath::try_new`].
#[must_use]
pub fn build_validated_store_root_path(
    overrides: ValidatedStoreRootPathConstructorParamsOverrides,
) -> ValidatedStoreRootPath {
    ValidatedStoreRootPath::try_new(build_validated_store_root_path_constructor_params(
        overrides,
    ))
    .expect("built ValidatedStoreRootPathConstructorParams satisfy ST-02 store-root path rules")
}

/// Optional field overrides for [`build_validated_store_root_set_constructor_params`] and [`build_validated_store_root_set`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedStoreRootSetConstructorParamsOverrides {
    /// Optional replacement host path syntax.
    pub path_syntax: Option<PathSyntaxKind>,
    /// Optional replacement six-root map.
    pub roots: Option<BTreeMap<StoreRootKind, ValidatedStoreRootPath>>,
}

/// Builds a valid [`ValidatedStoreRootSetConstructorParams`] containing six pairwise-distinct `ST-02` paths.
#[must_use]
pub fn build_validated_store_root_set_constructor_params(
    overrides: ValidatedStoreRootSetConstructorParamsOverrides,
) -> ValidatedStoreRootSetConstructorParams {
    let path_syntax = overrides
        .path_syntax
        .unwrap_or(PathSyntaxKind::PosixAbsolute);
    let roots = overrides.roots.unwrap_or_else(|| {
        let mut map = BTreeMap::new();
        for root in StoreRootKind::ALL {
            map.insert(
                root,
                build_validated_store_root_path(ValidatedStoreRootPathConstructorParamsOverrides {
                    store_root: Some(root),
                    path_syntax: Some(path_syntax),
                    raw_path: None,
                }),
            );
        }
        map
    });
    ValidatedStoreRootSetConstructorParams { path_syntax, roots }
}

/// Optional field overrides for [`build_update_store_root_path_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdateStoreRootPathParamsOverrides {
    /// Optional replacement store root being repointed.
    pub root: Option<StoreRootKind>,
    /// Optional replacement validated target directory path.
    pub new_path: Option<ValidatedStoreRootPath>,
}

/// Builds a valid [`UpdateStoreRootPathParams`] targeting a distinct repointed directory.
#[must_use]
pub fn build_update_store_root_path_params(
    overrides: UpdateStoreRootPathParamsOverrides,
) -> UpdateStoreRootPathParams {
    let root = overrides.root.unwrap_or(StoreRootKind::PlaintextCas);
    let new_path = overrides.new_path.unwrap_or_else(|| {
        build_validated_store_root_path(ValidatedStoreRootPathConstructorParamsOverrides {
            store_root: Some(root),
            path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            raw_path: Some("/var/lib/chaintorrent/repointed-plaintext-cas".to_owned()),
        })
    });
    UpdateStoreRootPathParams { root, new_path }
}

/// Builds a validated [`ValidatedStoreRootSet`] via [`ValidatedStoreRootSet::try_new`].
#[must_use]
pub fn build_validated_store_root_set(
    overrides: ValidatedStoreRootSetConstructorParamsOverrides,
) -> ValidatedStoreRootSet {
    ValidatedStoreRootSet::try_new(build_validated_store_root_set_constructor_params(overrides))
        .expect("built ValidatedStoreRootSetConstructorParams satisfy six distinct ST-02 roots")
}

/// Optional field overrides for [`build_validated_https_endpoint_url_constructor_params`] and [`build_validated_https_endpoint_url`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedHttpsEndpointUrlConstructorParamsOverrides {
    /// Optional replacement attributed setting identifier.
    pub setting: Option<SettingIdentifier>,
    /// Optional replacement HTTPS URL string.
    pub raw_url: Option<String>,
}

/// Builds a valid [`ValidatedHttpsEndpointUrlConstructorParams`].
#[must_use]
pub fn build_validated_https_endpoint_url_constructor_params(
    overrides: ValidatedHttpsEndpointUrlConstructorParamsOverrides,
) -> ValidatedHttpsEndpointUrlConstructorParams {
    ValidatedHttpsEndpointUrlConstructorParams {
        setting: overrides
            .setting
            .unwrap_or(SettingIdentifier::ChainArchiveEndpoint),
        raw_url: overrides
            .raw_url
            .unwrap_or_else(|| "https://archive.chaintorrent.example/v1".to_owned()),
    }
}

/// Builds a validated [`ValidatedHttpsEndpointUrl`] via [`ValidatedHttpsEndpointUrl::try_new`].
#[must_use]
pub fn build_validated_https_endpoint_url(
    overrides: ValidatedHttpsEndpointUrlConstructorParamsOverrides,
) -> ValidatedHttpsEndpointUrl {
    ValidatedHttpsEndpointUrl::try_new(build_validated_https_endpoint_url_constructor_params(
        overrides,
    ))
    .expect("built ValidatedHttpsEndpointUrlConstructorParams satisfy HTTPS URL rules")
}

/// Optional field overrides for [`build_validated_loopback_http_url_constructor_params`] and [`build_validated_loopback_http_url`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedLoopbackHttpUrlConstructorParamsOverrides {
    /// Optional replacement attributed setting identifier.
    pub setting: Option<SettingIdentifier>,
    /// Optional replacement loopback HTTP URL string.
    pub raw_url: Option<String>,
}

/// Builds a valid [`ValidatedLoopbackHttpUrlConstructorParams`].
#[must_use]
pub fn build_validated_loopback_http_url_constructor_params(
    overrides: ValidatedLoopbackHttpUrlConstructorParamsOverrides,
) -> ValidatedLoopbackHttpUrlConstructorParams {
    ValidatedLoopbackHttpUrlConstructorParams {
        setting: overrides
            .setting
            .unwrap_or(SettingIdentifier::SeedHostRqbitHttpEndpoint),
        raw_url: overrides
            .raw_url
            .unwrap_or_else(|| "http://127.0.0.1:3030".to_owned()),
    }
}

/// Optional field overrides for [`build_loopback_http_from_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoopbackHttpFromPortParamsOverrides {
    /// Optional replacement closed loopback host literal.
    pub host: Option<LoopbackHostKind>,
    /// Optional replacement unprivileged loopback port.
    pub port: Option<SettingsLoopbackPort>,
}

/// Builds a valid [`LoopbackHttpFromPortParams`].
#[must_use]
pub fn build_loopback_http_from_port_params(
    overrides: LoopbackHttpFromPortParamsOverrides,
) -> LoopbackHttpFromPortParams {
    LoopbackHttpFromPortParams {
        host: overrides.host.unwrap_or(LoopbackHostKind::Ipv4Loopback),
        port: overrides.port.unwrap_or_else(|| {
            build_settings_loopback_port(SettingsLoopbackPortConstructorParamsOverrides {
                port: Some(3_030),
            })
        }),
    }
}

/// Builds a validated [`ValidatedLoopbackHttpUrl`] via [`ValidatedLoopbackHttpUrl::try_new`].
#[must_use]
pub fn build_validated_loopback_http_url(
    overrides: ValidatedLoopbackHttpUrlConstructorParamsOverrides,
) -> ValidatedLoopbackHttpUrl {
    ValidatedLoopbackHttpUrl::try_new(build_validated_loopback_http_url_constructor_params(
        overrides,
    ))
    .expect("built ValidatedLoopbackHttpUrlConstructorParams satisfy loopback HTTP URL rules")
}

/// Optional field overrides for [`build_validated_service_endpoint_url_constructor_params`] and [`build_validated_service_endpoint_url`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedServiceEndpointUrlConstructorParamsOverrides {
    /// Optional replacement attributed setting identifier.
    pub setting: Option<SettingIdentifier>,
    /// Optional replacement HTTPS or loopback HTTP service URL string.
    pub raw_url: Option<String>,
}

/// Builds a valid [`ValidatedServiceEndpointUrlConstructorParams`].
#[must_use]
pub fn build_validated_service_endpoint_url_constructor_params(
    overrides: ValidatedServiceEndpointUrlConstructorParamsOverrides,
) -> ValidatedServiceEndpointUrlConstructorParams {
    ValidatedServiceEndpointUrlConstructorParams {
        setting: overrides
            .setting
            .unwrap_or(SettingIdentifier::SeedHostRqbitHttpEndpoint),
        raw_url: overrides
            .raw_url
            .unwrap_or_else(|| "http://127.0.0.1:3030".to_owned()),
    }
}

/// Optional field overrides for [`build_validated_service_endpoint_from_kind_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedServiceEndpointFromKindParamsOverrides {
    /// Optional replacement validated service endpoint kind.
    pub kind: Option<ValidatedServiceEndpointKind>,
}

/// Builds a valid [`ValidatedServiceEndpointFromKindParams`].
#[must_use]
pub fn build_validated_service_endpoint_from_kind_params(
    overrides: ValidatedServiceEndpointFromKindParamsOverrides,
) -> ValidatedServiceEndpointFromKindParams {
    ValidatedServiceEndpointFromKindParams {
        kind: overrides.kind.unwrap_or_else(|| {
            ValidatedServiceEndpointKind::LoopbackHttp(build_validated_loopback_http_url(
                ValidatedLoopbackHttpUrlConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_https_service_endpoint_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HttpsServiceEndpointParamsOverrides {
    /// Optional replacement validated remote HTTPS endpoint URL.
    pub url: Option<ValidatedHttpsEndpointUrl>,
}

/// Builds a valid [`HttpsServiceEndpointParams`].
#[must_use]
pub fn build_https_service_endpoint_params(
    overrides: HttpsServiceEndpointParamsOverrides,
) -> HttpsServiceEndpointParams {
    HttpsServiceEndpointParams {
        url: overrides.url.unwrap_or_else(|| {
            build_validated_https_endpoint_url(
                ValidatedHttpsEndpointUrlConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Builds a validated [`ValidatedServiceEndpointUrl`] via [`ValidatedServiceEndpointUrl::try_new`].
#[must_use]
pub fn build_validated_service_endpoint_url(
    overrides: ValidatedServiceEndpointUrlConstructorParamsOverrides,
) -> ValidatedServiceEndpointUrl {
    ValidatedServiceEndpointUrl::try_new(build_validated_service_endpoint_url_constructor_params(
        overrides,
    ))
    .expect("built ValidatedServiceEndpointUrlConstructorParams satisfy service endpoint URL rules")
}
