//! Multi-sample `proptest` valid settings generator and shrinking malformed-settings byte and JSON generators for [`super`].

use std::collections::BTreeSet;

use lifecycle_port::declaration::{
    LifecycleLockScope, LifecyclePrivilegeScope, LifecycleRestartPolicy,
    MAX_LIFECYCLE_DEADLINE_MILLIS, MAX_LIFECYCLE_LEASE_TTL_MILLIS, MIN_LIFECYCLE_DEADLINE_MILLIS,
    MIN_LIFECYCLE_LEASE_TTL_MILLIS,
};
use proptest::prelude::{Just, Strategy, prop_oneof};
use serde_json::{Value, json};

use super::interface::{
    MAX_SYSTEMD_RETRY_ATTEMPTS, MAX_SYSTEMD_RETRY_BACKOFF_MILLIS, MAX_SYSTEMD_SETTINGS_JSON_BYTES,
    MAX_SYSTEMD_SHUTDOWN_GRACE_MILLIS, MIN_SYSTEMD_RETRY_BACKOFF_MILLIS,
    MIN_SYSTEMD_SHUTDOWN_GRACE_MILLIS, SystemdLifecycleSettingsBytesStrategy,
    SystemdLifecycleSettingsConstructorParams, SystemdLifecycleSettingsJsonStrategy,
    SystemdLifecycleSettingsParamsStrategy, SystemdSettingsField, SystemdSettingsSchemaVersion,
};
use super::mock::{
    SystemdLifecycleSettingsDocumentCorruptions, invalidate_systemd_lifecycle_settings_document,
};

fn arb_valid_unit_namespace() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("a".to_owned()),
        Just("chaintorrent".to_owned()),
        Just("ct.daemon-01_prod".to_owned()),
        Just("a".repeat(32)),
    ]
}

fn arb_valid_root_pair() -> impl Strategy<Value = (String, String)> {
    prop_oneof![
        Just((
            "/run/chaintorrent/locks".to_owned(),
            "/etc/systemd/system".to_owned(),
        )),
        Just(("/a".to_owned(), "/b".to_owned())),
        Just((
            "/var/run/ct-locks.v1".to_owned(),
            "/usr/local/lib/systemd/system".to_owned(),
        )),
    ]
}

fn arb_privilege_scope_set() -> impl Strategy<Value = BTreeSet<LifecyclePrivilegeScope>> {
    prop_oneof![
        Just(BTreeSet::from([LifecyclePrivilegeScope::UserPersistent])),
        Just(BTreeSet::from([LifecyclePrivilegeScope::SystemElevated])),
        Just(LifecyclePrivilegeScope::ALL.into_iter().collect()),
    ]
}

fn arb_lock_scope_set() -> impl Strategy<Value = BTreeSet<LifecycleLockScope>> {
    prop_oneof![
        Just(BTreeSet::from([
            LifecycleLockScope::UserPrincipalSingleInstance
        ])),
        Just(BTreeSet::from([LifecycleLockScope::MachineSingleInstance])),
        Just(LifecycleLockScope::ALL.into_iter().collect()),
    ]
}

fn arb_restart_policy() -> impl Strategy<Value = LifecycleRestartPolicy> {
    prop_oneof![
        Just(LifecycleRestartPolicy::OnFailure),
        Just(LifecycleRestartPolicy::Always),
        Just(LifecycleRestartPolicy::Never),
    ]
}

/// Generates valid [`SystemdLifecycleSettingsConstructorParams`] across boundary extremes, scopes, restart policies, and zero/bounded retry profiles.
pub fn arb_systemd_lifecycle_settings_params() -> SystemdLifecycleSettingsParamsStrategy {
    (
        arb_valid_unit_namespace(),
        arb_valid_root_pair(),
        arb_privilege_scope_set(),
        arb_lock_scope_set(),
        arb_restart_policy(),
        MIN_LIFECYCLE_LEASE_TTL_MILLIS..=MAX_LIFECYCLE_LEASE_TTL_MILLIS,
        MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS,
        0_u8..=MAX_SYSTEMD_RETRY_ATTEMPTS,
    )
        .prop_flat_map(
            |(
                unit_namespace,
                (lock_root_dir, unit_file_root_dir),
                allowed_privilege_scopes,
                allowed_lock_scopes,
                default_restart_policy,
                lock_lease_ttl_millis,
                supervisor_deadline_millis,
                max_retry_attempts,
            )| {
                let grace_max = supervisor_deadline_millis.min(MAX_SYSTEMD_SHUTDOWN_GRACE_MILLIS);
                let backoff_max = supervisor_deadline_millis.min(MAX_SYSTEMD_RETRY_BACKOFF_MILLIS);
                let backoff_strat = if max_retry_attempts == 0 {
                    Just((None, None)).boxed()
                } else {
                    (MIN_SYSTEMD_RETRY_BACKOFF_MILLIS..=backoff_max)
                        .prop_flat_map(move |base| {
                            (base..=backoff_max).prop_map(move |max| (Some(base), Some(max)))
                        })
                        .boxed()
                };
                (MIN_SYSTEMD_SHUTDOWN_GRACE_MILLIS..=grace_max, backoff_strat).prop_map(
                    move |(
                        systemctl_shutdown_grace_millis,
                        (retry_base_backoff_millis, retry_max_backoff_millis),
                    )| {
                        SystemdLifecycleSettingsConstructorParams {
                            schema_version: SystemdSettingsSchemaVersion::V1,
                            unit_namespace: unit_namespace.clone(),
                            lock_root_dir: lock_root_dir.clone(),
                            unit_file_root_dir: unit_file_root_dir.clone(),
                            allowed_privilege_scopes: allowed_privilege_scopes.clone(),
                            allowed_lock_scopes: allowed_lock_scopes.clone(),
                            default_restart_policy,
                            lock_lease_ttl_millis,
                            supervisor_deadline_millis,
                            systemctl_shutdown_grace_millis,
                            max_retry_attempts,
                            retry_base_backoff_millis,
                            retry_max_backoff_millis,
                        }
                    },
                )
            },
        )
        .boxed()
}

/// Generates shrinking malformed `serde_json::Value` documents covering every admission refusal branch (`XA-01`).
pub fn arb_malformed_systemd_lifecycle_settings_json() -> SystemdLifecycleSettingsJsonStrategy {
    prop_oneof![
        // Non-object roots
        Just(Value::Null),
        Just(json!(true)),
        Just(json!(42)),
        Just(json!("v1")),
        Just(json!([])),
        // Unknown key & missing/unsupported schema_version
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                insert_extra_entry: Some(("unknown_key".to_owned(), json!(1))),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                remove_field: Some(SystemdSettingsField::SchemaVersion),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                override_field: Some((SystemdSettingsField::SchemaVersion, json!("v9"))),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        // Type mismatches and integer range overflows
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                override_field: Some((SystemdSettingsField::UnitNamespace, json!(123))),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                override_field: Some((SystemdSettingsField::LockLeaseTtlMillis, json!(-1))),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                override_field: Some((SystemdSettingsField::MaxRetryAttempts, json!(256))),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                override_field: Some((SystemdSettingsField::AllowedLockScopes, json!([1]))),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        // Duplicate list entries and declaration refusals
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                override_field: Some((
                    SystemdSettingsField::AllowedPrivilegeScopes,
                    json!(["user_persistent", "user_persistent"]),
                )),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                override_field: Some((SystemdSettingsField::DefaultRestartPolicy, json!("bogus"))),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        // Namespace, POSIX paths, coincident roots, empty sets
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                override_field: Some((SystemdSettingsField::UnitNamespace, json!("a".repeat(33)))),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                override_field: Some((SystemdSettingsField::LockRootDir, json!("/"))),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                override_field: Some((SystemdSettingsField::UnitFileRootDir, json!("/run/a//b"))),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                override_field: Some((SystemdSettingsField::LockRootDir, json!("/run/same"))),
                secondary_override_field: Some((
                    SystemdSettingsField::UnitFileRootDir,
                    json!("/run/same"),
                )),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                override_field: Some((SystemdSettingsField::AllowedPrivilegeScopes, json!([]))),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        // Lease, deadline, shutdown grace, and retry backoff refusals
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                override_field: Some((SystemdSettingsField::LockLeaseTtlMillis, json!(999))),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                override_field: Some((SystemdSettingsField::SupervisorDeadlineMillis, json!(499))),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                override_field: Some((SystemdSettingsField::ShutdownGraceMillis, json!(60_001))),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                override_field: Some((
                    SystemdSettingsField::SupervisorDeadlineMillis,
                    json!(1_000),
                )),
                secondary_override_field: Some((
                    SystemdSettingsField::ShutdownGraceMillis,
                    json!(2_000),
                )),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                override_field: Some((SystemdSettingsField::MaxRetryAttempts, json!(4))),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_systemd_lifecycle_settings_document(
            SystemdLifecycleSettingsDocumentCorruptions {
                override_field: Some((SystemdSettingsField::RetryBaseBackoffMillis, json!(100))),
                ..SystemdLifecycleSettingsDocumentCorruptions::default()
            }
        )),
    ]
    .boxed()
}

/// Generates shrinking malformed raw settings byte slices for unit tests and fuzz-target seeding (`XA-01`).
pub fn arb_malformed_systemd_lifecycle_settings_bytes() -> SystemdLifecycleSettingsBytesStrategy {
    prop_oneof![
        Just(Vec::new()),
        Just(vec![b' '; MAX_SYSTEMD_SETTINGS_JSON_BYTES + 1]),
        Just(b"{".to_vec()),
        Just(vec![0xff, 0xfe, 0xfd]),
        arb_malformed_systemd_lifecycle_settings_json()
            .prop_map(|doc| serde_json::to_vec(&doc).unwrap_or_default()),
    ]
    .boxed()
}
