//! Multi-sample seeded `proptest` valid and malformed JSON configuration document generators for [`super`].

use lifecycle_port::declaration::{MAX_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_DEADLINE_MILLIS};
use proptest::prelude::*;
use serde_json::{Map, Value, json};

use super::interface::{
    DEFAULT_SCHEDULED_TASK_FOLDER_PREFIX, DEFAULT_SCHEDULED_TASK_NAME, MAX_LOCK_ROOT_BYTES,
    MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_MILLIS, MAX_SETTINGS_DOCUMENT_BYTES,
    MAX_SETTINGS_OBJECT_KEYS, MAX_TASK_FOLDER_PREFIX_BYTES, MIN_RETRY_BACKOFF_MILLIS,
};
use super::mock::{
    ScheduledTaskSettingsDocumentOverrides, TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
    build_valid_scheduled_task_settings_document,
};

fn arb_valid_task_name() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("a".to_owned()),
        Just(DEFAULT_SCHEDULED_TASK_NAME.to_owned()),
        Just("x".repeat(64)),
        "[a-z0-9][a-z0-9_-]{0,20}".prop_map(|s| s),
    ]
}

fn arb_valid_folder_prefix() -> impl Strategy<Value = String> {
    let max_prefix = format!(
        "\\{}",
        "A".repeat(MAX_TASK_FOLDER_PREFIX_BYTES.saturating_sub(1))
    );
    prop_oneof![
        Just("\\a".to_owned()),
        Just(DEFAULT_SCHEDULED_TASK_FOLDER_PREFIX.to_owned()),
        Just(max_prefix),
        ("[A-Za-z0-9_-]{1,12}", "[A-Za-z0-9_-]{1,12}").prop_map(|(a, b)| format!("\\{a}\\{b}")),
    ]
}

fn arb_valid_lock_root() -> impl Strategy<Value = String> {
    let max_root = format!("C:\\{}", "L".repeat(MAX_LOCK_ROOT_BYTES.saturating_sub(3)));
    prop_oneof![
        Just("C:\\a".to_owned()),
        Just(TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT.to_owned()),
        Just(max_root),
        (
            prop::sample::select(vec!['C', 'D', 'e']),
            "[A-Za-z0-9_-]{1,12}",
            "[A-Za-z0-9_-]{1,12}",
        )
            .prop_map(|(drive, a, b)| format!("{drive}:\\{a}\\{b}")),
    ]
}

/// Multi-sample seeded `proptest` generator emitting valid JSON settings documents across minimal defaults, explicit overrides, and boundary extremes.
pub fn arb_valid_scheduled_task_settings_document() -> impl Strategy<Value = Value> {
    let minimal_defaults = arb_valid_lock_root().prop_map(|lock_root| {
        build_valid_scheduled_task_settings_document(ScheduledTaskSettingsDocumentOverrides {
            lock_root: Some(lock_root),
            ..ScheduledTaskSettingsDocumentOverrides::default()
        })
    });

    let explicit_valid = (
        arb_valid_task_name(),
        arb_valid_folder_prefix(),
        arb_valid_lock_root(),
        MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS,
        0_u32..=MAX_RETRY_ATTEMPTS,
        MIN_RETRY_BACKOFF_MILLIS..=MAX_RETRY_BACKOFF_MILLIS,
        MIN_RETRY_BACKOFF_MILLIS..=MAX_RETRY_BACKOFF_MILLIS,
    )
        .prop_map(
            |(task_name, task_folder_prefix, lock_root, deadline, retries, b1, b2)| {
                let capped_1 = b1.min(deadline);
                let capped_2 = b2.min(deadline);
                let initial = capped_1.min(capped_2);
                let max_backoff = capped_1.max(capped_2);
                build_valid_scheduled_task_settings_document(
                    ScheduledTaskSettingsDocumentOverrides {
                        task_name: Some(task_name),
                        task_folder_prefix: Some(task_folder_prefix),
                        lock_root: Some(lock_root),
                        supervisor_deadline_millis: Some(deadline),
                        max_retry_attempts: Some(retries),
                        initial_retry_backoff_millis: Some(initial),
                        max_retry_backoff_millis: Some(max_backoff),
                        ..ScheduledTaskSettingsDocumentOverrides::default()
                    },
                )
            },
        );

    let exact_min_extremes = Just(build_valid_scheduled_task_settings_document(
        ScheduledTaskSettingsDocumentOverrides {
            task_name: Some("a".to_owned()),
            task_folder_prefix: Some("\\a".to_owned()),
            lock_root: Some("C:\\a".to_owned()),
            supervisor_deadline_millis: Some(MIN_LIFECYCLE_DEADLINE_MILLIS),
            max_retry_attempts: Some(0),
            initial_retry_backoff_millis: Some(MIN_RETRY_BACKOFF_MILLIS),
            max_retry_backoff_millis: Some(MIN_RETRY_BACKOFF_MILLIS),
            ..ScheduledTaskSettingsDocumentOverrides::default()
        },
    ));

    let exact_max_extremes = Just(build_valid_scheduled_task_settings_document(
        ScheduledTaskSettingsDocumentOverrides {
            task_name: Some("z".repeat(64)),
            task_folder_prefix: Some(format!(
                "\\{}",
                "Z".repeat(MAX_TASK_FOLDER_PREFIX_BYTES.saturating_sub(1))
            )),
            lock_root: Some(format!(
                "D:\\{}",
                "R".repeat(MAX_LOCK_ROOT_BYTES.saturating_sub(3))
            )),
            supervisor_deadline_millis: Some(MAX_LIFECYCLE_DEADLINE_MILLIS),
            max_retry_attempts: Some(MAX_RETRY_ATTEMPTS),
            initial_retry_backoff_millis: Some(MAX_RETRY_BACKOFF_MILLIS),
            max_retry_backoff_millis: Some(MAX_RETRY_BACKOFF_MILLIS),
            ..ScheduledTaskSettingsDocumentOverrides::default()
        },
    ));

    prop_oneof![
        minimal_defaults,
        explicit_valid,
        exact_min_extremes,
        exact_max_extremes,
    ]
}

/// Shrinking `proptest` generator emitting malformed JSON settings documents covering every pre-parse, structural, field, and cross-field refusal branch.
pub fn arb_malformed_scheduled_task_settings_document() -> impl Strategy<Value = Value> {
    let depth_breach = Just(json!({"a": {"b": {"c": {"d": 1}}}}));
    let node_breach = (65_usize..=80_usize).prop_map(|n| Value::Array(vec![json!(0); n]));
    let byte_breach = (MAX_SETTINGS_DOCUMENT_BYTES
        ..=MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(128))
        .prop_map(|n| {
            json!({
                "schema_version": "v1",
                "lock_root": "a".repeat(n),
            })
        });
    let non_object = prop_oneof![
        Just(Value::Null),
        Just(Value::Bool(true)),
        Just(json!(42)),
        Just(json!("v1")),
        Just(json!([])),
    ];
    let key_breach = Just({
        let mut map = Map::new();
        for idx in 0..=MAX_SETTINGS_OBJECT_KEYS {
            map.insert(format!("extra_{idx:02}"), json!(1));
        }
        Value::Object(map)
    });
    let unknown_field = prop::sample::select(vec![
        "host_platform",
        "privilege_scope",
        "lock_scope",
        "lifecycle_identifier",
        "unexpected_key",
    ])
    .prop_map(|key| {
        json!({
            "schema_version": "v1",
            "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
            key: "x",
        })
    });
    let missing_required = prop_oneof![
        Just(json!({ "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT })),
        Just(json!({ "schema_version": "v1" })),
    ];
    let wrong_type = prop_oneof![
        Just(json!({ "schema_version": 1, "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT })),
        Just(json!({ "schema_version": "v1", "lock_root": true })),
        Just(
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "task_name": 9 })
        ),
        Just(
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "supervisor_deadline_millis": "15000" })
        ),
        Just(
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "max_retry_attempts": -1 })
        ),
        Just(
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "initial_retry_backoff_millis": 1.5 })
        ),
    ];
    let bad_values = prop_oneof![
        Just(
            json!({ "schema_version": "v99", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT })
        ),
        Just(
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "task_name": "" })
        ),
        Just(
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "task_folder_prefix": "ChainTorrent" })
        ),
        Just(
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "task_folder_prefix": "\\ChainTorrent\\" })
        ),
        Just(json!({ "schema_version": "v1", "lock_root": "C:\\" })),
        Just(json!({ "schema_version": "v1", "lock_root": "\\\\server\\share\\locks" })),
        Just(json!({ "schema_version": "v1", "lock_root": "C:\\Users\\..\\locks" })),
        Just(json!({ "schema_version": "v1", "lock_root": "C:/Users/locks" })),
        Just(
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "supervisor_deadline_millis": 499 })
        ),
        Just(
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "supervisor_deadline_millis": 300_001 })
        ),
        Just(
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "max_retry_attempts": 9 })
        ),
        Just(
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "initial_retry_backoff_millis": 49 })
        ),
        Just(
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "max_retry_backoff_millis": 30_001 })
        ),
        Just(
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "initial_retry_backoff_millis": 500, "max_retry_backoff_millis": 200 })
        ),
        Just(
            json!({ "schema_version": "v1", "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT, "supervisor_deadline_millis": 500, "initial_retry_backoff_millis": 100, "max_retry_backoff_millis": 1_000 })
        ),
    ];

    prop_oneof![
        depth_breach,
        node_breach,
        byte_breach,
        non_object,
        key_breach,
        unknown_field,
        missing_required,
        wrong_type,
        bad_values,
    ]
}
