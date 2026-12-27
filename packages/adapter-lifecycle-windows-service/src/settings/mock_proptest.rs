//! Multi-sample `proptest` valid settings generator and shrinking malformed-settings byte and JSON generators for [`super`].

use std::collections::BTreeSet;

use lifecycle_port::declaration::{
    LifecycleLockScope, LifecycleRestartPolicy, MAX_LIFECYCLE_DEADLINE_MILLIS,
    MAX_LIFECYCLE_LEASE_TTL_MILLIS, MIN_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
};
use proptest::prelude::{Just, Strategy, prop_oneof};
use serde_json::{Value, json};

use super::interface::{
    MAX_WINDOWS_LOCK_ROOT_BYTES, MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS,
    MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS, MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES,
    MAX_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS, MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
    MIN_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS, WindowsServiceLifecycleSettingsBytesStrategy,
    WindowsServiceLifecycleSettingsConstructorParams, WindowsServiceLifecycleSettingsJsonStrategy,
    WindowsServiceLifecycleSettingsParamsStrategy, WindowsServiceSettingsField,
    WindowsServiceSettingsSchemaVersion,
};
use super::mock::{
    WindowsServiceLifecycleSettingsDocumentCorruptions,
    invalidate_windows_service_lifecycle_settings_document,
};

fn arb_valid_service_name_prefix() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("a".to_owned()),
        Just("chaintorrent".to_owned()),
        Just("ct.svc-01_prod".to_owned()),
        Just("a".repeat(32)),
    ]
}

fn arb_valid_windows_lock_root() -> impl Strategy<Value = String> {
    let max_root = format!(r"C:\{}", "a".repeat(MAX_WINDOWS_LOCK_ROOT_BYTES - 3));
    prop_oneof![
        Just(r"C:\ProgramData\ChainTorrent\locks".to_owned()),
        Just(r"D:\a".to_owned()),
        Just(r"Z:\var\ct_locks-v1.0\console\com0".to_owned()),
        Just(max_root),
    ]
}

fn arb_lock_scope_set() -> impl Strategy<Value = BTreeSet<LifecycleLockScope>> {
    prop_oneof![
        Just(BTreeSet::from([LifecycleLockScope::MachineSingleInstance])),
        Just(BTreeSet::from([
            LifecycleLockScope::UserPrincipalSingleInstance
        ])),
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

/// Generates valid [`WindowsServiceLifecycleSettingsConstructorParams`] across boundary extremes, scopes, restart policies, and zero/bounded retry profiles.
pub fn arb_windows_service_lifecycle_settings_params()
-> WindowsServiceLifecycleSettingsParamsStrategy {
    (
        arb_valid_service_name_prefix(),
        arb_valid_windows_lock_root(),
        arb_lock_scope_set(),
        arb_restart_policy(),
        MIN_LIFECYCLE_LEASE_TTL_MILLIS..=MAX_LIFECYCLE_LEASE_TTL_MILLIS,
        MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS,
        0_u8..=MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS,
    )
        .prop_flat_map(
            |(
                service_name_prefix,
                lock_root_dir,
                allowed_lock_scopes,
                default_restart_policy,
                lock_lease_ttl_millis,
                supervisor_deadline_millis,
                max_retry_attempts,
            )| {
                let grace_max =
                    supervisor_deadline_millis.min(MAX_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS);
                let backoff_max =
                    supervisor_deadline_millis.min(MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS);
                let backoff_strat = if max_retry_attempts == 0 {
                    Just((None, None)).boxed()
                } else {
                    (MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS..=backoff_max)
                        .prop_flat_map(move |base| {
                            (base..=backoff_max).prop_map(move |max| (Some(base), Some(max)))
                        })
                        .boxed()
                };
                (
                    MIN_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS..=grace_max,
                    backoff_strat,
                )
                    .prop_map(
                        move |(
                            scm_shutdown_grace_millis,
                            (retry_base_backoff_millis, retry_max_backoff_millis),
                        )| {
                            WindowsServiceLifecycleSettingsConstructorParams {
                                schema_version: WindowsServiceSettingsSchemaVersion::V1,
                                service_name_prefix: service_name_prefix.clone(),
                                lock_root_dir: lock_root_dir.clone(),
                                allowed_lock_scopes: allowed_lock_scopes.clone(),
                                default_restart_policy,
                                lock_lease_ttl_millis,
                                supervisor_deadline_millis,
                                scm_shutdown_grace_millis,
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
pub fn arb_malformed_windows_service_lifecycle_settings_json()
-> WindowsServiceLifecycleSettingsJsonStrategy {
    let oversized_root = format!(r"C:\{}", "a".repeat(MAX_WINDOWS_LOCK_ROOT_BYTES - 2));
    prop_oneof![
        // Non-object roots
        Just(Value::Null),
        Just(json!(true)),
        Just(json!(42)),
        Just(json!("v1")),
        Just(json!([])),
        // Unknown key & missing/unsupported schema_version
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                insert_extra_entry: Some(("unknown_key".to_owned(), json!(1))),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                remove_field: Some(WindowsServiceSettingsField::SchemaVersion),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((WindowsServiceSettingsField::SchemaVersion, json!("v9"))),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        // Type mismatches and integer range overflows
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((WindowsServiceSettingsField::ServiceNamePrefix, json!(123))),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((WindowsServiceSettingsField::LockLeaseTtlMillis, json!(-1))),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((WindowsServiceSettingsField::MaxRetryAttempts, json!(256))),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((WindowsServiceSettingsField::AllowedLockScopes, json!([1]))),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        // Duplicate list entries and declaration refusals
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((
                    WindowsServiceSettingsField::AllowedLockScopes,
                    json!(["machine_single_instance", "machine_single_instance"]),
                )),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((
                    WindowsServiceSettingsField::DefaultRestartPolicy,
                    json!("bogus"),
                )),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        // Service-name prefix, Windows lock-root path variants, and empty lock scopes
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((
                    WindowsServiceSettingsField::ServiceNamePrefix,
                    json!("a".repeat(33)),
                )),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((
                    WindowsServiceSettingsField::LockRootDir,
                    json!(r"relative\locks"),
                )),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((
                    WindowsServiceSettingsField::LockRootDir,
                    json!(r"\\server\share\locks"),
                )),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((
                    WindowsServiceSettingsField::LockRootDir,
                    json!(r"\\?\C:\locks"),
                )),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((
                    WindowsServiceSettingsField::LockRootDir,
                    json!("C:/ProgramData/locks"),
                )),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((
                    WindowsServiceSettingsField::LockRootDir,
                    json!(r"C:\ProgramData\..\locks"),
                )),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((
                    WindowsServiceSettingsField::LockRootDir,
                    json!(r"C:\ProgramData\NUL.txt"),
                )),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((
                    WindowsServiceSettingsField::LockRootDir,
                    json!(r"C:\ProgramData\locks."),
                )),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((
                    WindowsServiceSettingsField::LockRootDir,
                    json!(oversized_root),
                )),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((WindowsServiceSettingsField::AllowedLockScopes, json!([]))),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        // Lease, deadline, shutdown grace, and retry backoff refusals
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((WindowsServiceSettingsField::LockLeaseTtlMillis, json!(999))),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((
                    WindowsServiceSettingsField::SupervisorDeadlineMillis,
                    json!(499),
                )),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((
                    WindowsServiceSettingsField::ShutdownGraceMillis,
                    json!(60_001),
                )),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((
                    WindowsServiceSettingsField::SupervisorDeadlineMillis,
                    json!(1_000),
                )),
                secondary_override_field: Some((
                    WindowsServiceSettingsField::ShutdownGraceMillis,
                    json!(2_000),
                )),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((WindowsServiceSettingsField::MaxRetryAttempts, json!(4))),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
        Just(invalidate_windows_service_lifecycle_settings_document(
            WindowsServiceLifecycleSettingsDocumentCorruptions {
                override_field: Some((
                    WindowsServiceSettingsField::RetryBaseBackoffMillis,
                    json!(100),
                )),
                ..WindowsServiceLifecycleSettingsDocumentCorruptions::default()
            }
        )),
    ]
    .boxed()
}

/// Generates shrinking malformed raw settings byte slices for unit tests and fuzz-target seeding (`XA-01`).
pub fn arb_malformed_windows_service_lifecycle_settings_bytes()
-> WindowsServiceLifecycleSettingsBytesStrategy {
    prop_oneof![
        Just(Vec::new()),
        Just(vec![b' '; MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES + 1]),
        Just(b"{".to_vec()),
        Just(vec![0xff, 0xfe, 0xfd]),
        arb_malformed_windows_service_lifecycle_settings_json()
            .prop_map(|doc| serde_json::to_vec(&doc).unwrap_or_default()),
    ]
    .boxed()
}
