//! Reusable `test-support` builders (`*Overrides`, `build_*`), shrinking `proptest` valid/malformed settings generators, and persisted fuzz regression fixtures for [`super`].

use std::collections::BTreeSet;

use proptest::prelude::*;
use redirect_port::declaration::{
    RedirectBackupPolicy, RedirectLoopbackPort, RedirectLoopbackPortConstructorParamsOverrides,
    RedirectPassthroughCount, RedirectPassthroughCountConstructorParamsOverrides, RedirectScope,
    RedirectTargetBindingKind, build_redirect_loopback_port, build_redirect_passthrough_count,
};
use serde_json::{Map, Value, json};

use super::interface::{
    DEFAULT_APPLY_DEADLINE_MILLIS, DEFAULT_BACKUP_POLICY, DEFAULT_FINALIZE_DEADLINE_MILLIS,
    DEFAULT_MAX_LOOPBACK_PORT, DEFAULT_MAX_NPMRC_FILE_BYTES, DEFAULT_MAX_PASSTHROUGH_SCOPES,
    DEFAULT_MIN_LOOPBACK_PORT, DEFAULT_OBSERVE_DEADLINE_MILLIS, DEFAULT_RESTORE_DEADLINE_MILLIS,
    MAX_CALL_DEADLINE_MILLIS, MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES, MAX_NPMRC_FILE_BYTES,
    MIN_CALL_DEADLINE_MILLIS, MIN_NPMRC_FILE_BYTES, NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1,
    NpmBackupAndPassthroughBounds, NpmBackupAndPassthroughBoundsParams, NpmLoopbackPortBounds,
    NpmLoopbackPortBoundsParams, NpmRedirectCallDeadlines, NpmRedirectCallDeadlinesParams,
    NpmRedirectSettings, NpmRedirectSettingsParams, NpmrcTargetBounds, NpmrcTargetBoundsParams,
};

const DEFAULT_USER_NPMRC_ROOT_PREFIX: &str = "/home/chaintorrent";
const DEFAULT_WORKSPACE_ROOT_PREFIX: &str = "/workspaces/chaintorrent";

/// Optional field overrides for [`build_npmrc_target_bounds_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NpmrcTargetBoundsParamsOverrides {
    /// Optional replacement set of admitted [`RedirectScope`] values.
    pub allowed_scopes: Option<BTreeSet<RedirectScope>>,
    /// Optional replacement set of admitted [`RedirectTargetBindingKind`] values.
    pub allowed_target_bindings: Option<BTreeSet<RedirectTargetBindingKind>>,
    /// Optional replacement user `.npmrc` root prefix (`Some(None)` clears the prefix).
    pub user_npmrc_root_prefix: Option<Option<String>>,
    /// Optional replacement workspace root prefix (`Some(None)` clears the prefix).
    pub workspace_root_prefix: Option<Option<String>>,
    /// Optional replacement maximum `.npmrc` file byte ceiling.
    pub max_npmrc_file_bytes: Option<u64>,
}

/// Builds a valid [`NpmrcTargetBoundsParams`] with all scopes, all target bindings, explicit holder-scoped prefixes, and `DEFAULT_MAX_NPMRC_FILE_BYTES`.
#[must_use]
pub fn build_npmrc_target_bounds_params(
    overrides: NpmrcTargetBoundsParamsOverrides,
) -> NpmrcTargetBoundsParams {
    NpmrcTargetBoundsParams {
        allowed_scopes: overrides
            .allowed_scopes
            .unwrap_or_else(|| RedirectScope::ALL.into_iter().collect()),
        allowed_target_bindings: overrides
            .allowed_target_bindings
            .unwrap_or_else(|| RedirectTargetBindingKind::ALL.into_iter().collect()),
        user_npmrc_root_prefix: overrides
            .user_npmrc_root_prefix
            .unwrap_or_else(|| Some(String::from(DEFAULT_USER_NPMRC_ROOT_PREFIX))),
        workspace_root_prefix: overrides
            .workspace_root_prefix
            .unwrap_or_else(|| Some(String::from(DEFAULT_WORKSPACE_ROOT_PREFIX))),
        max_npmrc_file_bytes: overrides
            .max_npmrc_file_bytes
            .unwrap_or(DEFAULT_MAX_NPMRC_FILE_BYTES),
    }
}

/// Optional field overrides for [`build_npmrc_target_bounds`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NpmrcTargetBoundsOverrides {
    /// Optional replacement set of admitted [`RedirectScope`] values.
    pub allowed_scopes: Option<BTreeSet<RedirectScope>>,
    /// Optional replacement set of admitted [`RedirectTargetBindingKind`] values.
    pub allowed_target_bindings: Option<BTreeSet<RedirectTargetBindingKind>>,
    /// Optional replacement user `.npmrc` root prefix (`Some(None)` clears the prefix).
    pub user_npmrc_root_prefix: Option<Option<String>>,
    /// Optional replacement workspace root prefix (`Some(None)` clears the prefix).
    pub workspace_root_prefix: Option<Option<String>>,
    /// Optional replacement maximum `.npmrc` file byte ceiling.
    pub max_npmrc_file_bytes: Option<u64>,
}

/// Builds a validated [`NpmrcTargetBounds`] using declared defaults and overrides.
#[must_use]
pub fn build_npmrc_target_bounds(overrides: NpmrcTargetBoundsOverrides) -> NpmrcTargetBounds {
    let params = build_npmrc_target_bounds_params(NpmrcTargetBoundsParamsOverrides {
        allowed_scopes: overrides.allowed_scopes,
        allowed_target_bindings: overrides.allowed_target_bindings,
        user_npmrc_root_prefix: overrides.user_npmrc_root_prefix,
        workspace_root_prefix: overrides.workspace_root_prefix,
        max_npmrc_file_bytes: overrides.max_npmrc_file_bytes,
    });
    NpmrcTargetBounds {
        allowed_scopes: params.allowed_scopes,
        allowed_target_bindings: params.allowed_target_bindings,
        user_npmrc_root_prefix: params.user_npmrc_root_prefix,
        workspace_root_prefix: params.workspace_root_prefix,
        max_npmrc_file_bytes: params.max_npmrc_file_bytes,
    }
}

/// Optional field overrides for [`build_npm_loopback_port_bounds_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NpmLoopbackPortBoundsParamsOverrides {
    /// Optional replacement minimum unprivileged loopback port.
    pub min_port: Option<RedirectLoopbackPort>,
    /// Optional replacement maximum unprivileged loopback port.
    pub max_port: Option<RedirectLoopbackPort>,
}

/// Builds a valid [`NpmLoopbackPortBoundsParams`] spanning `DEFAULT_MIN_LOOPBACK_PORT..=DEFAULT_MAX_LOOPBACK_PORT`.
#[must_use]
pub fn build_npm_loopback_port_bounds_params(
    overrides: NpmLoopbackPortBoundsParamsOverrides,
) -> NpmLoopbackPortBoundsParams {
    NpmLoopbackPortBoundsParams {
        min_port: overrides.min_port.unwrap_or_else(|| {
            build_redirect_loopback_port(RedirectLoopbackPortConstructorParamsOverrides {
                port: Some(DEFAULT_MIN_LOOPBACK_PORT),
            })
        }),
        max_port: overrides.max_port.unwrap_or_else(|| {
            build_redirect_loopback_port(RedirectLoopbackPortConstructorParamsOverrides {
                port: Some(DEFAULT_MAX_LOOPBACK_PORT),
            })
        }),
    }
}

/// Optional field overrides for [`build_npm_loopback_port_bounds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NpmLoopbackPortBoundsOverrides {
    /// Optional replacement minimum unprivileged loopback port.
    pub min_port: Option<RedirectLoopbackPort>,
    /// Optional replacement maximum unprivileged loopback port.
    pub max_port: Option<RedirectLoopbackPort>,
}

/// Builds a validated [`NpmLoopbackPortBounds`] using declared defaults and overrides.
#[must_use]
pub fn build_npm_loopback_port_bounds(
    overrides: NpmLoopbackPortBoundsOverrides,
) -> NpmLoopbackPortBounds {
    let params = build_npm_loopback_port_bounds_params(NpmLoopbackPortBoundsParamsOverrides {
        min_port: overrides.min_port,
        max_port: overrides.max_port,
    });
    NpmLoopbackPortBounds {
        min_port: params.min_port,
        max_port: params.max_port,
    }
}

/// Optional field overrides for [`build_npm_backup_and_passthrough_bounds_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NpmBackupAndPassthroughBoundsParamsOverrides {
    /// Optional replacement default backup drift policy.
    pub default_backup_policy: Option<RedirectBackupPolicy>,
    /// Optional replacement set of admitted backup drift policies.
    pub allowed_backup_policies: Option<BTreeSet<RedirectBackupPolicy>>,
    /// Optional replacement maximum preserved passthrough rule count.
    pub max_passthrough_scopes: Option<RedirectPassthroughCount>,
}

/// Builds a valid [`NpmBackupAndPassthroughBoundsParams`] defaulting to `DEFAULT_BACKUP_POLICY`, all policies, and `DEFAULT_MAX_PASSTHROUGH_SCOPES`.
#[must_use]
pub fn build_npm_backup_and_passthrough_bounds_params(
    overrides: NpmBackupAndPassthroughBoundsParamsOverrides,
) -> NpmBackupAndPassthroughBoundsParams {
    NpmBackupAndPassthroughBoundsParams {
        default_backup_policy: overrides
            .default_backup_policy
            .unwrap_or(DEFAULT_BACKUP_POLICY),
        allowed_backup_policies: overrides
            .allowed_backup_policies
            .unwrap_or_else(|| RedirectBackupPolicy::ALL.into_iter().collect()),
        max_passthrough_scopes: overrides.max_passthrough_scopes.unwrap_or_else(|| {
            build_redirect_passthrough_count(RedirectPassthroughCountConstructorParamsOverrides {
                count: Some(DEFAULT_MAX_PASSTHROUGH_SCOPES),
            })
        }),
    }
}

/// Optional field overrides for [`build_npm_backup_and_passthrough_bounds`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NpmBackupAndPassthroughBoundsOverrides {
    /// Optional replacement default backup drift policy.
    pub default_backup_policy: Option<RedirectBackupPolicy>,
    /// Optional replacement set of admitted backup drift policies.
    pub allowed_backup_policies: Option<BTreeSet<RedirectBackupPolicy>>,
    /// Optional replacement maximum preserved passthrough rule count.
    pub max_passthrough_scopes: Option<RedirectPassthroughCount>,
}

/// Builds a validated [`NpmBackupAndPassthroughBounds`] using declared defaults and overrides.
#[must_use]
pub fn build_npm_backup_and_passthrough_bounds(
    overrides: NpmBackupAndPassthroughBoundsOverrides,
) -> NpmBackupAndPassthroughBounds {
    let params = build_npm_backup_and_passthrough_bounds_params(
        NpmBackupAndPassthroughBoundsParamsOverrides {
            default_backup_policy: overrides.default_backup_policy,
            allowed_backup_policies: overrides.allowed_backup_policies,
            max_passthrough_scopes: overrides.max_passthrough_scopes,
        },
    );
    NpmBackupAndPassthroughBounds {
        default_backup_policy: params.default_backup_policy,
        allowed_backup_policies: params.allowed_backup_policies,
        max_passthrough_scopes: params.max_passthrough_scopes,
    }
}

/// Optional field overrides for [`build_npm_redirect_call_deadlines_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NpmRedirectCallDeadlinesParamsOverrides {
    /// Optional replacement `BackupAndApply` deadline in milliseconds.
    pub apply_deadline_millis: Option<u64>,
    /// Optional replacement `CompensateRestore` deadline in milliseconds.
    pub restore_deadline_millis: Option<u64>,
    /// Optional replacement `FinalizeRedirect` deadline in milliseconds.
    pub finalize_deadline_millis: Option<u64>,
    /// Optional replacement `observe_settlement` deadline in milliseconds.
    pub observe_deadline_millis: Option<u64>,
}

/// Builds a valid [`NpmRedirectCallDeadlinesParams`] using shipped default millisecond deadlines.
#[must_use]
pub fn build_npm_redirect_call_deadlines_params(
    overrides: NpmRedirectCallDeadlinesParamsOverrides,
) -> NpmRedirectCallDeadlinesParams {
    NpmRedirectCallDeadlinesParams {
        apply_deadline_millis: overrides
            .apply_deadline_millis
            .unwrap_or(DEFAULT_APPLY_DEADLINE_MILLIS),
        restore_deadline_millis: overrides
            .restore_deadline_millis
            .unwrap_or(DEFAULT_RESTORE_DEADLINE_MILLIS),
        finalize_deadline_millis: overrides
            .finalize_deadline_millis
            .unwrap_or(DEFAULT_FINALIZE_DEADLINE_MILLIS),
        observe_deadline_millis: overrides
            .observe_deadline_millis
            .unwrap_or(DEFAULT_OBSERVE_DEADLINE_MILLIS),
    }
}

/// Optional field overrides for [`build_npm_redirect_call_deadlines`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NpmRedirectCallDeadlinesOverrides {
    /// Optional replacement `BackupAndApply` deadline in milliseconds.
    pub apply_deadline_millis: Option<u64>,
    /// Optional replacement `CompensateRestore` deadline in milliseconds.
    pub restore_deadline_millis: Option<u64>,
    /// Optional replacement `FinalizeRedirect` deadline in milliseconds.
    pub finalize_deadline_millis: Option<u64>,
    /// Optional replacement `observe_settlement` deadline in milliseconds.
    pub observe_deadline_millis: Option<u64>,
}

/// Builds a validated [`NpmRedirectCallDeadlines`] using shipped default millisecond deadlines and overrides.
#[must_use]
pub fn build_npm_redirect_call_deadlines(
    overrides: NpmRedirectCallDeadlinesOverrides,
) -> NpmRedirectCallDeadlines {
    let params =
        build_npm_redirect_call_deadlines_params(NpmRedirectCallDeadlinesParamsOverrides {
            apply_deadline_millis: overrides.apply_deadline_millis,
            restore_deadline_millis: overrides.restore_deadline_millis,
            finalize_deadline_millis: overrides.finalize_deadline_millis,
            observe_deadline_millis: overrides.observe_deadline_millis,
        });
    NpmRedirectCallDeadlines {
        apply_deadline_millis: params.apply_deadline_millis,
        restore_deadline_millis: params.restore_deadline_millis,
        finalize_deadline_millis: params.finalize_deadline_millis,
        observe_deadline_millis: params.observe_deadline_millis,
    }
}

/// Optional field overrides for [`build_npm_redirect_settings_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NpmRedirectSettingsParamsOverrides {
    /// Optional replacement schema version.
    pub schema_version: Option<u16>,
    /// Optional replacement target-bounds constructor parameters.
    pub target_bounds: Option<NpmrcTargetBoundsParams>,
    /// Optional replacement loopback-port-bounds constructor parameters.
    pub loopback_port_bounds: Option<NpmLoopbackPortBoundsParams>,
    /// Optional replacement backup-and-passthrough constructor parameters.
    pub backup_and_passthrough: Option<NpmBackupAndPassthroughBoundsParams>,
    /// Optional replacement call-deadlines constructor parameters.
    pub call_deadlines: Option<NpmRedirectCallDeadlinesParams>,
}

/// Builds a valid [`NpmRedirectSettingsParams`] using shipped defaults and overrides.
#[must_use]
pub fn build_npm_redirect_settings_params(
    overrides: NpmRedirectSettingsParamsOverrides,
) -> NpmRedirectSettingsParams {
    NpmRedirectSettingsParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1),
        target_bounds: overrides
            .target_bounds
            .unwrap_or_else(|| build_npmrc_target_bounds_params(Default::default())),
        loopback_port_bounds: overrides
            .loopback_port_bounds
            .unwrap_or_else(|| build_npm_loopback_port_bounds_params(Default::default())),
        backup_and_passthrough: overrides
            .backup_and_passthrough
            .unwrap_or_else(|| build_npm_backup_and_passthrough_bounds_params(Default::default())),
        call_deadlines: overrides
            .call_deadlines
            .unwrap_or_else(|| build_npm_redirect_call_deadlines_params(Default::default())),
    }
}

/// Optional field overrides for [`build_npm_redirect_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NpmRedirectSettingsOverrides {
    /// Optional replacement schema version.
    pub schema_version: Option<u16>,
    /// Optional replacement validated [`NpmrcTargetBounds`].
    pub target_bounds: Option<NpmrcTargetBounds>,
    /// Optional replacement validated [`NpmLoopbackPortBounds`].
    pub loopback_port_bounds: Option<NpmLoopbackPortBounds>,
    /// Optional replacement validated [`NpmBackupAndPassthroughBounds`].
    pub backup_and_passthrough: Option<NpmBackupAndPassthroughBounds>,
    /// Optional replacement validated [`NpmRedirectCallDeadlines`].
    pub call_deadlines: Option<NpmRedirectCallDeadlines>,
}

/// Builds a validated [`NpmRedirectSettings`] using shipped defaults and overrides.
#[must_use]
pub fn build_npm_redirect_settings(overrides: NpmRedirectSettingsOverrides) -> NpmRedirectSettings {
    NpmRedirectSettings {
        schema_version: overrides
            .schema_version
            .unwrap_or(NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1),
        target_bounds: overrides
            .target_bounds
            .unwrap_or_else(|| build_npmrc_target_bounds(Default::default())),
        loopback_port_bounds: overrides
            .loopback_port_bounds
            .unwrap_or_else(|| build_npm_loopback_port_bounds(Default::default())),
        backup_and_passthrough: overrides
            .backup_and_passthrough
            .unwrap_or_else(|| build_npm_backup_and_passthrough_bounds(Default::default())),
        call_deadlines: overrides
            .call_deadlines
            .unwrap_or_else(|| build_npm_redirect_call_deadlines(Default::default())),
    }
}

/// Deterministic shrinking `proptest` strategy producing valid v1 JSON settings documents admitted by [`super::admit_npm_redirect_settings_bytes`].
pub fn arb_valid_npm_redirect_settings_json() -> BoxedStrategy<String> {
    let user_prefix = prop_oneof![
        Just(String::from("/home/alice")),
        Just(String::from("/Users/bob")),
        Just(String::from(r"C:\Users\alice")),
    ];
    let workspace_prefix = prop_oneof![
        Just(String::from("/workspaces/app")),
        Just(String::from("/srv/projects/repo")),
        Just(String::from(r"D:\Workspaces\pkg")),
    ];
    let port_pair = (DEFAULT_MIN_LOOPBACK_PORT..=DEFAULT_MAX_LOOPBACK_PORT)
        .prop_flat_map(|min_port| (Just(min_port), min_port..=DEFAULT_MAX_LOOPBACK_PORT));
    let policy_idx = 0_usize..RedirectBackupPolicy::ALL.len();

    (
        user_prefix,
        workspace_prefix,
        MIN_NPMRC_FILE_BYTES..=MAX_NPMRC_FILE_BYTES,
        port_pair,
        policy_idx,
        0_u16..=DEFAULT_MAX_PASSTHROUGH_SCOPES,
        MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS,
        MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS,
        MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS,
        MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS,
    )
        .prop_map(
            |(
                user_root,
                workspace_root,
                max_file_bytes,
                (min_port, max_port),
                policy_index,
                max_passthrough,
                apply_ms,
                restore_ms,
                finalize_ms,
                observe_ms,
            )| {
                let default_policy = RedirectBackupPolicy::ALL
                    .get(policy_index)
                    .copied()
                    .unwrap_or(DEFAULT_BACKUP_POLICY);
                let mut map = Map::new();
                map.insert(
                    String::from("schema_version"),
                    json!(NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1),
                );
                map.insert(
                    String::from("allowed_scopes"),
                    json!(
                        RedirectScope::ALL
                            .iter()
                            .map(|scope| scope.name())
                            .collect::<Vec<_>>()
                    ),
                );
                map.insert(
                    String::from("allowed_target_bindings"),
                    json!(
                        RedirectTargetBindingKind::ALL
                            .iter()
                            .map(|kind| kind.name())
                            .collect::<Vec<_>>()
                    ),
                );
                map.insert(String::from("user_npmrc_root_prefix"), json!(user_root));
                map.insert(String::from("workspace_root_prefix"), json!(workspace_root));
                map.insert(String::from("max_npmrc_file_bytes"), json!(max_file_bytes));
                map.insert(String::from("min_loopback_port"), json!(min_port));
                map.insert(String::from("max_loopback_port"), json!(max_port));
                map.insert(
                    String::from("default_backup_policy"),
                    json!(default_policy.name()),
                );
                map.insert(
                    String::from("allowed_backup_policies"),
                    json!(
                        RedirectBackupPolicy::ALL
                            .iter()
                            .map(|policy| policy.name())
                            .collect::<Vec<_>>()
                    ),
                );
                map.insert(
                    String::from("max_passthrough_scopes"),
                    json!(max_passthrough),
                );
                map.insert(String::from("apply_deadline_millis"), json!(apply_ms));
                map.insert(String::from("restore_deadline_millis"), json!(restore_ms));
                map.insert(String::from("finalize_deadline_millis"), json!(finalize_ms));
                map.insert(String::from("observe_deadline_millis"), json!(observe_ms));
                Value::Object(map).to_string()
            },
        )
        .boxed()
}

/// Deterministic shrinking `proptest` strategy producing malformed settings byte payloads refused by [`super::admit_npm_redirect_settings_bytes`].
pub fn arb_malformed_npm_redirect_settings_bytes() -> BoxedStrategy<Vec<u8>> {
    prop_oneof![
        Just(vec![b' '; MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES.saturating_add(1)]),
        Just(vec![0xFF_u8, 0xFE_u8, 0xFD_u8]),
        Just(b"{not-valid-json".to_vec()),
        Just(b"[[[[[1]]]]]".to_vec()),
        Just(b"[1, 2, 3]".to_vec()),
        Just(br#"{"schema_version":2,"user_npmrc_root_prefix":"/home/a","workspace_root_prefix":"/ws/a"}"#.to_vec()),
        Just(br#"{"schema_version":1,"unexpected_key":true}"#.to_vec()),
        Just(br#"{"schema_version":"1"}"#.to_vec()),
        Just(br#"{"schema_version":1,"allowed_scopes":["yarn"],"user_npmrc_root_prefix":"/home/a","workspace_root_prefix":"/ws/a"}"#.to_vec()),
        Just(br#"{"schema_version":1,"user_npmrc_root_prefix":"relative/path","workspace_root_prefix":"/ws/a"}"#.to_vec()),
        Just(br#"{"schema_version":1,"user_npmrc_root_prefix":"/home/../etc","workspace_root_prefix":"/ws/a"}"#.to_vec()),
        Just(br#"{"schema_version":1,"min_loopback_port":5000,"max_loopback_port":4000,"user_npmrc_root_prefix":"/home/a","workspace_root_prefix":"/ws/a"}"#.to_vec()),
        Just(br#"{"schema_version":1,"apply_deadline_millis":10,"user_npmrc_root_prefix":"/home/a","workspace_root_prefix":"/ws/a"}"#.to_vec()),
    ]
    .boxed()
}

/// Persisted malformed settings regression fixtures replayed by unit tests and `fuzz/fuzz_targets/settings.rs`.
#[must_use]
pub fn npm_redirect_settings_regression_fixtures() -> Vec<Vec<u8>> {
    vec![
        vec![b'a'; MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES.saturating_add(1)],
        vec![0x80_u8, 0xFF_u8],
        b"{".to_vec(),
        br#"{"schema_version":1,"a":{"b":{"c":{"d":{"e":1}}}}}"#.to_vec(),
        b"42".to_vec(),
        br#"{}"#.to_vec(),
        br#"{"schema_version":0}"#.to_vec(),
        br#"{"schema_version":1,"unknown_field":1}"#.to_vec(),
        br#"{"schema_version":1,"allowed_scopes":["unknown"],"user_npmrc_root_prefix":"/home/a","workspace_root_prefix":"/ws/a"}"#.to_vec(),
        br#"{"schema_version":1}"#.to_vec(),
        br#"{"schema_version":1,"user_npmrc_root_prefix":"","workspace_root_prefix":"/ws/a"}"#.to_vec(),
        br#"{"schema_version":1,"user_npmrc_root_prefix":"/home/a\u0000b","workspace_root_prefix":"/ws/a"}"#.to_vec(),
        br#"{"schema_version":1,"user_npmrc_root_prefix":"relative/npmrc","workspace_root_prefix":"/ws/a"}"#.to_vec(),
        br#"{"schema_version":1,"user_npmrc_root_prefix":"/home/alice/../root","workspace_root_prefix":"/ws/a"}"#.to_vec(),
        br#"{"schema_version":1,"max_npmrc_file_bytes":100,"user_npmrc_root_prefix":"/home/a","workspace_root_prefix":"/ws/a"}"#.to_vec(),
        br#"{"schema_version":1,"min_loopback_port":80,"user_npmrc_root_prefix":"/home/a","workspace_root_prefix":"/ws/a"}"#.to_vec(),
        br#"{"schema_version":1,"default_backup_policy":"force_restore_from_snapshot_on_drift","allowed_backup_policies":["fail_closed_on_config_drift"],"user_npmrc_root_prefix":"/home/a","workspace_root_prefix":"/ws/a"}"#.to_vec(),
        br#"{"schema_version":1,"observe_deadline_millis":999999,"user_npmrc_root_prefix":"/home/a","workspace_root_prefix":"/ws/a"}"#.to_vec(),
    ]
}
