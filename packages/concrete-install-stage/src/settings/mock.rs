//! Reusable `test-support` builders, persisted regression fixtures, and seeded `proptest` strategies for [`super`].

use std::collections::BTreeMap;

use install_stage_port::declaration::{
    IdentityOnboardingMode, InstallOperatingMode, InstallStoreRootKind,
    MAX_ACTIVE_PROBE_TIMEOUT_MILLIS, MAX_CHECKPOINT_LEASE_TTL_MILLIS,
    MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, MIN_CHECKPOINT_LEASE_TTL_MILLIS, StorePermissionScope,
    SwarmClientProvisioningMode,
};
use install_stage_port::port::MAX_INSTALL_ARTIFACT_BYTES;
use proptest::prelude::{BoxedStrategy, Just, Strategy, prop_oneof};
use proptest::sample::select;
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use serde_json::{Map, Value, json};

use super::interface::{
    DEFAULT_ACTIVE_PROBE_TIMEOUT_MILLIS, DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS,
    DEFAULT_MAX_INSTALL_ARTIFACT_BYTES, InstallSettingsField, MAX_SETTINGS_JSON_BYTES,
    MIN_INSTALL_ARTIFACT_BYTES, SETTINGS_SCHEMA_VERSION, ServiceElevationPolicy, Settings,
    SettingsConstructorParams,
};

/// Reduced malformed JSON byte fixtures persisted for deterministic unit-test and fuzz-target regression replay.
pub const SETTINGS_REGRESSION_CASES: &[&[u8]] = &[
    b"",
    b"\xff\xfe\xfd",
    b"{not-json",
    b"[]",
    b"42",
    b"true",
    b"null",
    br#""scalar""#,
    br#"{"a":{"b":{"c":{"d":1}}}}"#,
    br#"[[[[[]]]]]"#,
    br#"{"unknown_setting":true}"#,
    br#"{"schema_version":"1"}"#,
    br#"{"schema_version":4294967296}"#,
    br#"{"schema_version":0}"#,
    br#"{"schema_version":2}"#,
    br#"{"active_probe_timeout_millis":-1}"#,
    br#"{"active_probe_timeout_millis":999}"#,
    br#"{"active_probe_timeout_millis":300001}"#,
    br#"{"checkpoint_lease_ttl_millis":4999}"#,
    br#"{"checkpoint_lease_ttl_millis":3600001}"#,
    br#"{"max_install_artifact_bytes":0}"#,
    br#"{"max_install_artifact_bytes":536870913}"#,
    br#"{"service_elevation_policy":"root_only"}"#,
    br#"{"default_operating_mode":"offline"}"#,
    br#"{"default_swarm_provisioning":"delegated_unknown"}"#,
    br#"{"default_identity_onboarding":"anonymous"}"#,
    br#"{"default_release_compatibility_set_form":"legacy"}"#,
    br#"{"ipc_endpoint_scope":"world_readable"}"#,
    br#"{"store_root_scopes":[]}"#,
    br#"{"store_root_scopes":{"unknown_root":"current_principal_only"}}"#,
    br#"{"store_root_scopes":{"configuration":123}}"#,
    br#"{"store_root_scopes":{"configuration":"world_readable"}}"#,
    br#"{"default_operating_mode":"cache_only","default_identity_onboarding":"create_new_identity"}"#,
    br#"{"default_operating_mode":"full_networked","default_identity_onboarding":"disabled_cache_only"}"#,
    br#"{"service_elevation_policy":"require_user_service_only","store_root_scopes":{"configuration":"service_principal_scoped"}}"#,
    br#"{"service_elevation_policy":"require_user_service_only","ipc_endpoint_scope":"service_principal_scoped"}"#,
];

/// Optional field overrides for [`build_settings_constructor_params`] and [`build_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingsConstructorParamsOverrides {
    /// Optional replacement configuration schema version.
    pub schema_version: Option<u32>,
    /// Optional replacement active end-to-end readiness probe timeout in milliseconds.
    pub active_probe_timeout_millis: Option<u64>,
    /// Optional replacement durable checkpoint lease TTL in milliseconds.
    pub checkpoint_lease_ttl_millis: Option<u64>,
    /// Optional replacement signed native artifact byte ceiling.
    pub max_install_artifact_bytes: Option<u64>,
    /// Optional replacement host daemon service elevation policy.
    pub service_elevation_policy: Option<ServiceElevationPolicy>,
    /// Optional replacement default operating mode.
    pub default_operating_mode: Option<InstallOperatingMode>,
    /// Optional replacement default swarm client provisioning mode.
    pub default_swarm_provisioning: Option<SwarmClientProvisioningMode>,
    /// Optional replacement default identity onboarding mode.
    pub default_identity_onboarding: Option<IdentityOnboardingMode>,
    /// Optional replacement default release compatibility set form descriptor.
    pub default_release_compatibility_set_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    /// Optional replacement six-store-root permission scope map.
    pub root_scopes: Option<BTreeMap<InstallStoreRootKind, StorePermissionScope>>,
    /// Optional replacement local daemon IPC endpoint permission scope.
    pub ipc_endpoint_scope: Option<StorePermissionScope>,
}

/// Builds a valid [`SettingsConstructorParams`] defaulting to [`Settings::defaults`] values.
#[must_use]
pub fn build_settings_constructor_params(
    overrides: SettingsConstructorParamsOverrides,
) -> SettingsConstructorParams {
    let default_root_scopes: BTreeMap<InstallStoreRootKind, StorePermissionScope> =
        InstallStoreRootKind::ALL
            .into_iter()
            .map(|root| (root, StorePermissionScope::CurrentPrincipalOnly))
            .collect();
    SettingsConstructorParams {
        schema_version: overrides.schema_version.unwrap_or(SETTINGS_SCHEMA_VERSION),
        active_probe_timeout_millis: overrides
            .active_probe_timeout_millis
            .unwrap_or(DEFAULT_ACTIVE_PROBE_TIMEOUT_MILLIS),
        checkpoint_lease_ttl_millis: overrides
            .checkpoint_lease_ttl_millis
            .unwrap_or(DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS),
        max_install_artifact_bytes: overrides
            .max_install_artifact_bytes
            .unwrap_or(DEFAULT_MAX_INSTALL_ARTIFACT_BYTES),
        service_elevation_policy: overrides
            .service_elevation_policy
            .unwrap_or(ServiceElevationPolicy::PreferUserServiceFallback),
        default_operating_mode: overrides
            .default_operating_mode
            .unwrap_or(InstallOperatingMode::FullNetworked),
        default_swarm_provisioning: overrides
            .default_swarm_provisioning
            .unwrap_or(SwarmClientProvisioningMode::OwnedDefault),
        default_identity_onboarding: overrides
            .default_identity_onboarding
            .unwrap_or(IdentityOnboardingMode::CreateNewIdentity),
        default_release_compatibility_set_form: overrides
            .default_release_compatibility_set_form
            .unwrap_or(ReleaseCompatibilitySetFormDescriptor::DualStage),
        root_scopes: overrides.root_scopes.unwrap_or(default_root_scopes),
        ipc_endpoint_scope: overrides
            .ipc_endpoint_scope
            .unwrap_or(StorePermissionScope::CurrentPrincipalOnly),
    }
}

/// Builds a valid [`Settings`] via [`Settings::try_new`] over [`build_settings_constructor_params`].
#[must_use]
pub fn build_settings(overrides: SettingsConstructorParamsOverrides) -> Settings {
    match Settings::try_new(build_settings_constructor_params(overrides)) {
        Ok(settings) => settings,
        Err(error) => unreachable!("build_settings received invalid overrides: {error}"),
    }
}

fn arb_probe_timeout_millis() -> BoxedStrategy<u64> {
    prop_oneof![
        Just(MIN_ACTIVE_PROBE_TIMEOUT_MILLIS),
        Just(DEFAULT_ACTIVE_PROBE_TIMEOUT_MILLIS),
        Just(MAX_ACTIVE_PROBE_TIMEOUT_MILLIS),
        MIN_ACTIVE_PROBE_TIMEOUT_MILLIS..=MAX_ACTIVE_PROBE_TIMEOUT_MILLIS,
    ]
    .boxed()
}

fn arb_lease_ttl_millis() -> BoxedStrategy<u64> {
    prop_oneof![
        Just(MIN_CHECKPOINT_LEASE_TTL_MILLIS),
        Just(DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS),
        Just(MAX_CHECKPOINT_LEASE_TTL_MILLIS),
        MIN_CHECKPOINT_LEASE_TTL_MILLIS..=MAX_CHECKPOINT_LEASE_TTL_MILLIS,
    ]
    .boxed()
}

fn arb_artifact_bytes() -> BoxedStrategy<u64> {
    prop_oneof![
        Just(MIN_INSTALL_ARTIFACT_BYTES),
        Just(DEFAULT_MAX_INSTALL_ARTIFACT_BYTES),
        MIN_INSTALL_ARTIFACT_BYTES..=MAX_INSTALL_ARTIFACT_BYTES,
    ]
    .boxed()
}

fn arb_mode_and_identity() -> BoxedStrategy<(InstallOperatingMode, Option<IdentityOnboardingMode>)>
{
    prop_oneof![
        Just((InstallOperatingMode::CacheOnly, None)),
        Just((
            InstallOperatingMode::CacheOnly,
            Some(IdentityOnboardingMode::DisabledCacheOnly),
        )),
        Just((InstallOperatingMode::FullNetworked, None)),
        Just((
            InstallOperatingMode::FullNetworked,
            Some(IdentityOnboardingMode::CreateNewIdentity),
        )),
        Just((
            InstallOperatingMode::FullNetworked,
            Some(IdentityOnboardingMode::ImportExistingIdentity),
        )),
    ]
    .boxed()
}

fn arb_scope_for_policy(policy: ServiceElevationPolicy) -> BoxedStrategy<StorePermissionScope> {
    match policy {
        ServiceElevationPolicy::RequireUserServiceOnly => {
            Just(StorePermissionScope::CurrentPrincipalOnly).boxed()
        }
        ServiceElevationPolicy::PreferUserServiceFallback
        | ServiceElevationPolicy::PreferElevatedSystemService => {
            select(StorePermissionScope::ALL.to_vec()).boxed()
        }
    }
}

/// Seeded `proptest` strategy emitting valid JSON configuration byte buffers covering all closed variants, numeric extremes, `CacheOnly`/`FullNetworked` modes, and partial or complete six-store-root override maps.
pub fn arb_valid_settings_json_bytes() -> BoxedStrategy<Vec<u8>> {
    let base = (
        proptest::bool::ANY,
        arb_probe_timeout_millis(),
        arb_lease_ttl_millis(),
        arb_artifact_bytes(),
        select(ServiceElevationPolicy::ALL.to_vec()),
        arb_mode_and_identity(),
        select(SwarmClientProvisioningMode::ALL.to_vec()),
        select(ReleaseCompatibilitySetFormDescriptor::ALL.to_vec()),
    );
    base.prop_flat_map(
        |(
            include_schema_version,
            probe_timeout,
            lease_ttl,
            artifact_bytes,
            elevation_policy,
            (operating_mode, identity_opt),
            swarm_provisioning,
            release_set_form,
        )| {
            let root_flags = proptest::collection::vec(
                (proptest::bool::ANY, arb_scope_for_policy(elevation_policy)),
                InstallStoreRootKind::ALL.len(),
            );
            (
                root_flags,
                proptest::option::of(arb_scope_for_policy(elevation_policy)),
            )
                .prop_map(move |(root_entries, ipc_opt)| {
                    let mut root = Map::new();
                    if include_schema_version {
                        root.insert(
                            InstallSettingsField::SchemaVersion.name().to_owned(),
                            json!(SETTINGS_SCHEMA_VERSION),
                        );
                    }
                    root.insert(
                        InstallSettingsField::ActiveProbeTimeoutMillis
                            .name()
                            .to_owned(),
                        json!(probe_timeout),
                    );
                    root.insert(
                        InstallSettingsField::CheckpointLeaseTtlMillis
                            .name()
                            .to_owned(),
                        json!(lease_ttl),
                    );
                    root.insert(
                        InstallSettingsField::MaxInstallArtifactBytes
                            .name()
                            .to_owned(),
                        json!(artifact_bytes),
                    );
                    root.insert(
                        InstallSettingsField::ServiceElevationPolicy
                            .name()
                            .to_owned(),
                        json!(elevation_policy.name()),
                    );
                    root.insert(
                        InstallSettingsField::DefaultOperatingMode.name().to_owned(),
                        json!(operating_mode.name()),
                    );
                    root.insert(
                        InstallSettingsField::DefaultSwarmProvisioning
                            .name()
                            .to_owned(),
                        json!(swarm_provisioning.name()),
                    );
                    if let Some(identity) = identity_opt {
                        root.insert(
                            InstallSettingsField::DefaultIdentityOnboarding
                                .name()
                                .to_owned(),
                            json!(identity.name()),
                        );
                    }
                    root.insert(
                        InstallSettingsField::DefaultReleaseCompatibilitySetForm
                            .name()
                            .to_owned(),
                        json!(release_set_form.name()),
                    );
                    let mut scopes_map = Map::new();
                    for (store_root, (include_root, scope)) in
                        InstallStoreRootKind::ALL.into_iter().zip(root_entries)
                    {
                        if include_root {
                            scopes_map.insert(store_root.name().to_owned(), json!(scope.name()));
                        }
                    }
                    if !scopes_map.is_empty() {
                        root.insert(
                            InstallSettingsField::StoreRootScopes.name().to_owned(),
                            Value::Object(scopes_map),
                        );
                    }
                    if let Some(ipc_scope) = ipc_opt {
                        root.insert(
                            InstallSettingsField::IpcEndpointScope.name().to_owned(),
                            json!(ipc_scope.name()),
                        );
                    }
                    serde_json::to_vec(&Value::Object(root)).unwrap_or_else(|_| b"{}".to_vec())
                })
        },
    )
    .boxed()
}

/// Seeded `proptest` strategy emitting valid [`Settings`] values admitted from [`arb_valid_settings_json_bytes`].
pub fn arb_valid_settings() -> BoxedStrategy<Settings> {
    arb_valid_settings_json_bytes()
        .prop_map(|bytes| match Settings::admit_json_bytes(&bytes) {
            Ok(settings) => settings,
            Err(error) => unreachable!("arb_valid_settings_json_bytes must admit: {error}"),
        })
        .boxed()
}

/// Seeded `proptest` strategy emitting malformed, oversized, over-depth, unknown-field, out-of-bounds, and cross-field-conflicting JSON byte buffers.
pub fn arb_malformed_settings_json_bytes() -> BoxedStrategy<Vec<u8>> {
    let regression_samples = select(SETTINGS_REGRESSION_CASES.to_vec()).prop_map(<[u8]>::to_vec);
    let oversized_samples = (1_usize..=64_usize).prop_map(|extra| {
        let len = MAX_SETTINGS_JSON_BYTES.saturating_add(extra);
        vec![b' '; len]
    });
    let invalid_utf8_samples = (0_usize..=16_usize).prop_map(|prefix_len| {
        let mut buf = vec![b'{'; prefix_len];
        buf.push(0xFF_u8);
        buf.push(0xFE_u8);
        buf
    });
    let over_depth_samples = (5_usize..=8_usize).prop_map(|depth| {
        let mut out = Vec::new();
        for _ in 0..depth {
            out.extend_from_slice(br#"{"k":"#);
        }
        out.push(b'1');
        out.extend(std::iter::repeat_n(b'}', depth));
        out
    });
    let out_of_bounds_samples = prop_oneof![
        (0_u64..MIN_ACTIVE_PROBE_TIMEOUT_MILLIS)
            .prop_map(|v| { format!(r#"{{"active_probe_timeout_millis":{v}}}"#).into_bytes() }),
        (MAX_ACTIVE_PROBE_TIMEOUT_MILLIS.saturating_add(1)
            ..=MAX_ACTIVE_PROBE_TIMEOUT_MILLIS.saturating_add(1_000))
            .prop_map(|v| format!(r#"{{"active_probe_timeout_millis":{v}}}"#).into_bytes()),
        (0_u64..MIN_CHECKPOINT_LEASE_TTL_MILLIS)
            .prop_map(|v| { format!(r#"{{"checkpoint_lease_ttl_millis":{v}}}"#).into_bytes() }),
        (MAX_CHECKPOINT_LEASE_TTL_MILLIS.saturating_add(1)
            ..=MAX_CHECKPOINT_LEASE_TTL_MILLIS.saturating_add(1_000))
            .prop_map(|v| format!(r#"{{"checkpoint_lease_ttl_millis":{v}}}"#).into_bytes()),
        (MAX_INSTALL_ARTIFACT_BYTES.saturating_add(1)
            ..=MAX_INSTALL_ARTIFACT_BYTES.saturating_add(1_000))
            .prop_map(|v| format!(r#"{{"max_install_artifact_bytes":{v}}}"#).into_bytes()),
    ];
    prop_oneof![
        regression_samples,
        oversized_samples,
        invalid_utf8_samples,
        over_depth_samples,
        out_of_bounds_samples,
    ]
    .boxed()
}
