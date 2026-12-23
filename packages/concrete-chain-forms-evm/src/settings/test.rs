//! Unit, property-based, and conformance tests for Stage-1 `Base` EVM chain-forms zero-setting configuration admission (`CR-09`, `LC-13`).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::num::NonZeroUsize;

use chain_forms_port::declaration::{ChainFormsIdentifier, ChainWordLayout};
use telemetry_capture::capture::{
    ArmCaptureParamsOverrides, CapturedTelemetry, RecordedSpanId, arm, build_arm_capture_params,
};

use crate::settings::{
    AdmitEvmChainFormsSettingsFn, EvmChainFormsSettings, EvmChainFormsSettingsConformanceCheck,
    EvmChainFormsSettingsConstructorParamsOverrides, EvmChainFormsSettingsDepsOverrides,
    EvmChainFormsSettingsDocumentCorruptions, EvmChainFormsSettingsError,
    EvmChainFormsSettingsOverrides, EvmChainFormsSettingsParamsOverrides,
    EvmChainFormsSettingsRefusalKind, MAX_REPORTED_KEY_BYTES, MAX_REPORTED_UNEXPECTED_KEYS,
    NonObjectJsonKind, admit_evm_chain_forms_settings, build_evm_chain_forms_settings,
    build_evm_chain_forms_settings_constructor_params, build_evm_chain_forms_settings_deps,
    build_evm_chain_forms_settings_params, build_valid_evm_chain_forms_settings_document,
    invalidate_evm_chain_forms_settings_document, mock_admit_evm_chain_forms_settings,
};

pub(super) const SETTINGS_TELEMETRY_TARGET: &str = "concrete_chain_forms_evm::settings";

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn assert_no_secret_leak(case_label: &str, error: &EvmChainFormsSettingsError, secret: &str) {
    let display = error.to_string();
    let debug = format!("{error:?}");
    assert!(
        !display.contains(secret),
        "case `{case_label}` Display leaked JSON property value"
    );
    assert!(
        !debug.contains(secret),
        "case `{case_label}` Debug leaked JSON property value"
    );
}

pub(super) fn assert_admit_span_captured(
    case_label: &str,
    captured: &CapturedTelemetry,
    expected_routed_member: &str,
) -> RecordedSpanId {
    assert_eq!(
        captured.spans.len(),
        1,
        "case `{case_label}` expected exactly one captured span"
    );
    let span = &captured.spans[0];
    assert_eq!(
        span.target, SETTINGS_TELEMETRY_TARGET,
        "case `{case_label}` span target"
    );
    assert_eq!(
        span.name, "admit_evm_chain_forms_settings",
        "case `{case_label}` span name"
    );
    assert_eq!(
        span.level,
        tracing::Level::DEBUG,
        "case `{case_label}` span level"
    );
    assert_eq!(
        span.field("expected_member"),
        Some(ChainFormsIdentifier::Evm.name()),
        "case `{case_label}` span expected_member"
    );
    assert_eq!(
        span.field("routed_member"),
        Some(expected_routed_member),
        "case `{case_label}` span routed_member"
    );
    assert_eq!(
        span.parent_span_id, None,
        "case `{case_label}` span parent_span_id"
    );
    assert_eq!(span.enter_count, 1, "case `{case_label}` span enter_count");
    assert_eq!(span.exit_count, 1, "case `{case_label}` span exit_count");
    span.id
}

pub(super) fn assert_no_telemetry_secret_leak(
    case_label: &str,
    captured: &CapturedTelemetry,
    secret: &str,
) {
    for span in &captured.spans {
        assert!(
            !span.name.contains(secret) && !span.target.contains(secret),
            "case `{case_label}` span metadata leaked JSON property value"
        );
        for (field_name, field_value) in &span.fields {
            assert!(
                !field_name.contains(secret) && !field_value.contains(secret),
                "case `{case_label}` span field `{field_name}` leaked JSON property value"
            );
        }
    }
    for event in &captured.events {
        assert!(
            !event.target.contains(secret),
            "case `{case_label}` event target leaked JSON property value"
        );
        for (field_name, field_value) in &event.fields {
            assert!(
                !field_name.contains(secret) && !field_value.contains(secret),
                "case `{case_label}` event field `{field_name}` leaked JSON property value"
            );
        }
    }
}

/// Covers: CR-09, LC-13, BRANCH-SETTINGS-CLOSED-KIND-NAME
/// Contract: NonObjectJsonKind::ALL (len 5), EvmChainFormsSettingsRefusalKind::ALL (len 3), and EvmChainFormsSettingsConformanceCheck::ALL (len 4) are strictly ascending under Ord, reproduce under BTreeSet, map exhaustively via name(self) to distinct lowercase snake-case spellings, and diagnostic bound constants equal 16 and 128.
/// Arrange: NonObjectJsonKind::ALL, EvmChainFormsSettingsRefusalKind::ALL, and EvmChainFormsSettingsConformanceCheck::ALL.
/// Act: compare adjacent Ord pairs, round-trip reversed variants through BTreeSet, and collect name(self) spellings.
/// Assert: all three closed enums strictly ascend under Ord, BTreeSet reproduces ALL for each, NonObjectJsonKind spellings equal ["null", "bool", "number", "string", "array"] without "object", EvmChainFormsSettingsRefusalKind spellings equal ["member_mismatch", "non_object_document", "unexpected_keys"], EvmChainFormsSettingsConformanceCheck spellings equal ["empty_object", "member_mismatch", "non_object_document", "unexpected_keys"], and bounds equal 16 and 128.
#[test]
fn closed_kind_enums_order_and_canonical_spellings() {
    // Arrange
    let non_object_all = NonObjectJsonKind::ALL;
    let refusal_all = EvmChainFormsSettingsRefusalKind::ALL;
    let check_all = EvmChainFormsSettingsConformanceCheck::ALL;

    // Act
    let non_object_set: Vec<NonObjectJsonKind> = non_object_all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let non_object_names: Vec<&'static str> = non_object_all
        .into_iter()
        .map(NonObjectJsonKind::name)
        .collect();
    let refusal_set: Vec<EvmChainFormsSettingsRefusalKind> = refusal_all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let refusal_names: Vec<&'static str> = refusal_all
        .into_iter()
        .map(EvmChainFormsSettingsRefusalKind::name)
        .collect();
    let check_set: Vec<EvmChainFormsSettingsConformanceCheck> = check_all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let check_names: Vec<&'static str> = check_all
        .into_iter()
        .map(EvmChainFormsSettingsConformanceCheck::name)
        .collect();

    // Assert
    assert_eq!(MAX_REPORTED_UNEXPECTED_KEYS, 16);
    assert_eq!(MAX_REPORTED_KEY_BYTES, 128);
    assert!(non_object_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(non_object_set, non_object_all.to_vec());
    assert_eq!(
        non_object_names,
        vec!["null", "bool", "number", "string", "array"],
    );
    assert!(!non_object_names.contains(&"object"));
    assert!(refusal_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(refusal_set, refusal_all.to_vec());
    assert_eq!(
        refusal_names,
        vec!["member_mismatch", "non_object_document", "unexpected_keys"],
    );
    assert!(check_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(check_set, check_all.to_vec());
    assert_eq!(
        check_names,
        vec![
            "empty_object",
            "member_mismatch",
            "non_object_document",
            "unexpected_keys",
        ],
    );
} // closed_kind_enums_order_and_canonical_spellings

/// Covers: CR-09, LC-13, BRANCH-EVM-SETTINGS-CONSTRUCT-AND-PROJECT
/// Contract: EvmChainFormsSettings::new constructs the unique Stage-1 Base EVM zero-setting inhabitant projecting ChainFormsIdentifier::Evm and ChainWordLayout::EvmWords256.
/// Arrange: builder-produced constructor params and expected admitted settings.
/// Act: construct EvmChainFormsSettings::new and query member_identifier() and word_layout().
/// Assert: constructed value equals build_evm_chain_forms_settings(Default::default()), member_identifier() == ChainFormsIdentifier::Evm, and word_layout() == ChainWordLayout::EvmWords256.
#[test]
fn evm_settings_new_constructs_and_projects_fixed_stage1_invariants() {
    // Arrange
    let built_params = build_evm_chain_forms_settings_constructor_params(
        EvmChainFormsSettingsConstructorParamsOverrides::default(),
    );
    let expected = build_evm_chain_forms_settings(EvmChainFormsSettingsOverrides::default());

    // Act
    let from_builder = EvmChainFormsSettings::new(built_params);

    // Assert
    assert_eq!(from_builder, expected);
    assert_eq!(from_builder.member_identifier(), ChainFormsIdentifier::Evm);
    assert_eq!(from_builder.word_layout(), ChainWordLayout::EvmWords256);
} // evm_settings_new_constructs_and_projects_fixed_stage1_invariants

/// Covers: CR-09, LC-13, BRANCH-EVM-SETTINGS-ERROR-CLASSIFY-AND-RENDER
/// Contract: EvmChainFormsSettingsError::kind maps every refusal variant to its EvmChainFormsSettingsRefusalKind, expected_member always returns ChainFormsIdentifier::Evm, Error::source is None, the type is Send + Sync + 'static, and Display renders secret-free typed spellings, total_key_count, and bounded reported_keys.
/// Arrange: table of MemberMismatch, NonObjectDocument, UnexpectedKeys (untruncated), and UnexpectedKeys (truncated).
/// Act: query kind(), expected_member(), source(), and to_string() on each row.
/// Assert: every row matches its expected EvmChainFormsSettingsRefusalKind, expected_member == Evm, source is None, and Display contains all expected typed diagnostic fragments.
#[test]
fn evm_settings_error_classifies_and_renders_secret_free_diagnostics() {
    // Arrange
    assert_send_sync_static::<EvmChainFormsSettingsError>();
    let two = NonZeroUsize::new(2).unwrap();
    let cases = [
        (
            "member_mismatch_BRANCH-EVM-SETTINGS-ERROR-CLASSIFY-AND-RENDER",
            EvmChainFormsSettingsError::MemberMismatch {
                actual: ChainFormsIdentifier::Pq,
            },
            EvmChainFormsSettingsRefusalKind::MemberMismatch,
            vec!["member_mismatch", "evm", "pq"],
        ),
        (
            "non_object_BRANCH-EVM-SETTINGS-ERROR-CLASSIFY-AND-RENDER",
            EvmChainFormsSettingsError::NonObjectDocument {
                actual_kind: NonObjectJsonKind::Array,
            },
            EvmChainFormsSettingsRefusalKind::NonObjectDocument,
            vec!["non_object_document", "evm", "array"],
        ),
        (
            "unexpected_keys_exact_BRANCH-EVM-SETTINGS-ERROR-CLASSIFY-AND-RENDER",
            EvmChainFormsSettingsError::UnexpectedKeys {
                reported_keys: BTreeSet::from(["chain_id".to_owned(), "rpc_url".to_owned()]),
                total_key_count: two,
                truncated_key_names: false,
            },
            EvmChainFormsSettingsRefusalKind::UnexpectedKeys,
            vec!["unexpected_keys", "evm", "2", "chain_id", "rpc_url"],
        ),
        (
            "unexpected_keys_truncated_BRANCH-EVM-SETTINGS-ERROR-CLASSIFY-AND-RENDER",
            EvmChainFormsSettingsError::UnexpectedKeys {
                reported_keys: BTreeSet::from(["long_prefix".to_owned()]),
                total_key_count: NonZeroUsize::MIN,
                truncated_key_names: true,
            },
            EvmChainFormsSettingsRefusalKind::UnexpectedKeys,
            vec!["unexpected_keys", "evm", "1", "long_prefix", "truncated"],
        ),
    ];

    // Act & Assert
    for (label, error, expected_kind, expected_fragments) in cases {
        let actual_kind = error.kind();
        let actual_expected = error.expected_member();
        let rendered = error.to_string();

        assert_eq!(actual_kind, expected_kind, "case `{label}` kind");
        assert_eq!(
            actual_expected,
            ChainFormsIdentifier::Evm,
            "case `{label}` expected_member"
        );
        assert!(error.source().is_none(), "case `{label}` source");
        for fragment in expected_fragments {
            assert!(
                rendered.contains(fragment),
                "case `{label}` Display `{rendered}` missing `{fragment}`"
            );
        }
    }
} // evm_settings_error_classifies_and_renders_secret_free_diagnostics

/// Covers: CR-09, LC-13, BRANCH-ADMIT-SETTINGS-ACCEPT-EMPTY-OBJECT
/// Contract: admit_evm_chain_forms_settings accepts {} routed to ChainFormsIdentifier::Evm into EvmChainFormsSettings projecting Evm and EvmWords256, emits the DEBUG admit_evm_chain_forms_settings span and DEBUG acceptance outcome event linked to that span, and matches AdmitEvmChainFormsSettingsFn alongside mock_admit_evm_chain_forms_settings.
/// Arrange: built deps, params (expected_member: Evm), empty JSON objects from build_valid_evm_chain_forms_settings_document and default invalidator, function pointers, and bounded telemetry capture targeting "concrete_chain_forms_evm::settings".
/// Act: arm telemetry capture around admit_evm_chain_forms_settings for the direct empty object, then invoke admit_evm_chain_forms_settings for the baseline empty object and mock_admit_evm_chain_forms_settings.
/// Assert: every call returns Ok(EvmChainFormsSettings) projecting Evm and EvmWords256, captured telemetry holds one DEBUG span admit_evm_chain_forms_settings (expected_member == "evm", routed_member == "evm", parent_span_id == None, enter_count == 1, exit_count == 1) and one DEBUG event on "concrete_chain_forms_evm::settings" (member == "evm", word_layout == "evm_words_256") linked to that span.
#[test]
fn admit_settings_accepts_empty_object_for_evm_member() {
    // Arrange
    let deps = build_evm_chain_forms_settings_deps(EvmChainFormsSettingsDepsOverrides::default());
    let params =
        build_evm_chain_forms_settings_params(EvmChainFormsSettingsParamsOverrides::default());
    let expected = build_evm_chain_forms_settings(EvmChainFormsSettingsOverrides::default());
    let admit_fn: AdmitEvmChainFormsSettingsFn = admit_evm_chain_forms_settings;
    let mock_fn: AdmitEvmChainFormsSettingsFn = mock_admit_evm_chain_forms_settings;
    let direct_doc = build_valid_evm_chain_forms_settings_document();
    let baseline_doc = invalidate_evm_chain_forms_settings_document(
        EvmChainFormsSettingsDocumentCorruptions::default(),
    );

    // Act
    let guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![SETTINGS_TELEMETRY_TARGET.to_owned()]),
        max_records: Some(4),
    }));
    let direct_outcome = admit_fn(&deps, params, direct_doc);
    let captured = guard.finish();
    let baseline_outcome = admit_fn(&deps, params, baseline_doc);
    let mock_outcome = mock_fn(&deps, params, serde_json::Value::Null);

    // Assert
    assert_eq!(direct_outcome, Ok(expected));
    assert_eq!(baseline_outcome, Ok(expected));
    assert_eq!(mock_outcome, Ok(expected));
    let admitted = direct_outcome.unwrap();
    assert_eq!(admitted.member_identifier(), ChainFormsIdentifier::Evm);
    assert_eq!(admitted.word_layout(), ChainWordLayout::EvmWords256);

    let span_id = assert_admit_span_captured(
        "accept_empty_object_BRANCH-ADMIT-SETTINGS-ACCEPT-EMPTY-OBJECT",
        &captured,
        ChainFormsIdentifier::Evm.name(),
    );
    assert_eq!(captured.events.len(), 1);
    let event = &captured.events[0];
    assert_eq!(event.target, SETTINGS_TELEMETRY_TARGET);
    assert_eq!(event.level, tracing::Level::DEBUG);
    assert_eq!(event.parent_span_id, Some(span_id));
    assert_eq!(
        event.field("member"),
        Some(ChainFormsIdentifier::Evm.name())
    );
    assert_eq!(
        event.field("word_layout"),
        Some(ChainWordLayout::EvmWords256.name())
    );
} // admit_settings_accepts_empty_object_for_evm_member

/// Covers: CR-09, LC-13, BRANCH-ADMIT-SETTINGS-REFUSE-NON-EVM-MEMBER
/// Contract: admit_evm_chain_forms_settings refuses ChainFormsIdentifier::Pq ahead of inspecting payload across empty object, non-object, and secret-carrying extra-key objects, emitting a DEBUG admit_evm_chain_forms_settings span and WARN MemberMismatch outcome event linked to that span with zero secret leakage.
/// Arrange: deps, params with expected_member = ChainFormsIdentifier::Pq, table of three JSON payloads carrying a secret sentinel, and bounded telemetry capture targeting "concrete_chain_forms_evm::settings".
/// Act: arm telemetry capture and invoke admit_evm_chain_forms_settings on each payload.
/// Assert: every row returns Err(MemberMismatch { actual: Pq }), kind == MemberMismatch, expected_member == Evm, source is None, Display/Debug omit the secret sentinel, captured telemetry holds one DEBUG span admit_evm_chain_forms_settings (expected_member == "evm", routed_member == "pq", parent_span_id == None, enter_count == 1, exit_count == 1) and one WARN event on "concrete_chain_forms_evm::settings" (expected_member == "evm", actual_member == "pq", refusal_kind == "member_mismatch") linked to that span, and all captured span and event fields omit the secret sentinel.
#[test]
fn admit_settings_refuses_non_evm_member_ahead_of_payload_inspection() {
    // Arrange
    let deps = build_evm_chain_forms_settings_deps(EvmChainFormsSettingsDepsOverrides::default());
    let pq_params = build_evm_chain_forms_settings_params(EvmChainFormsSettingsParamsOverrides {
        expected_member: Some(ChainFormsIdentifier::Pq),
    });
    let secret = "TOP_SECRET_ROUTING_SENTINEL";
    let cases = [
        (
            "pq_empty_object_BRANCH-ADMIT-SETTINGS-REFUSE-NON-EVM-MEMBER",
            build_valid_evm_chain_forms_settings_document(),
        ),
        (
            "pq_non_object_BRANCH-ADMIT-SETTINGS-REFUSE-NON-EVM-MEMBER",
            invalidate_evm_chain_forms_settings_document(
                EvmChainFormsSettingsDocumentCorruptions {
                    replacement_value: Some(serde_json::Value::String(secret.to_owned())),
                    extra_entries: None,
                },
            ),
        ),
        (
            "pq_extra_keys_BRANCH-ADMIT-SETTINGS-REFUSE-NON-EVM-MEMBER",
            invalidate_evm_chain_forms_settings_document(
                EvmChainFormsSettingsDocumentCorruptions {
                    replacement_value: None,
                    extra_entries: Some(BTreeMap::from([(
                        "rpc_url".to_owned(),
                        serde_json::Value::String(secret.to_owned()),
                    )])),
                },
            ),
        ),
    ];

    // Act & Assert
    for (label, payload) in cases {
        let guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
            targets: Some(vec![SETTINGS_TELEMETRY_TARGET.to_owned()]),
            max_records: Some(4),
        }));
        let outcome = admit_evm_chain_forms_settings(&deps, pq_params, payload);
        let captured = guard.finish();

        assert_eq!(
            outcome,
            Err(EvmChainFormsSettingsError::MemberMismatch {
                actual: ChainFormsIdentifier::Pq,
            }),
            "case `{label}`"
        );
        let err = outcome.unwrap_err();
        assert_eq!(
            err.kind(),
            EvmChainFormsSettingsRefusalKind::MemberMismatch,
            "case `{label}`"
        );
        assert_eq!(
            err.expected_member(),
            ChainFormsIdentifier::Evm,
            "case `{label}`"
        );
        assert!(err.source().is_none(), "case `{label}`");
        assert_no_secret_leak(label, &err, secret);

        let span_id = assert_admit_span_captured(label, &captured, ChainFormsIdentifier::Pq.name());
        assert_eq!(
            captured.events.len(),
            1,
            "case `{label}` expected one outcome event"
        );
        let event = &captured.events[0];
        assert_eq!(
            event.target, SETTINGS_TELEMETRY_TARGET,
            "case `{label}` event target"
        );
        assert_eq!(
            event.level,
            tracing::Level::WARN,
            "case `{label}` event level"
        );
        assert_eq!(
            event.parent_span_id,
            Some(span_id),
            "case `{label}` event parent_span_id"
        );
        assert_eq!(
            event.field("expected_member"),
            Some(ChainFormsIdentifier::Evm.name()),
            "case `{label}` event expected_member"
        );
        assert_eq!(
            event.field("actual_member"),
            Some(ChainFormsIdentifier::Pq.name()),
            "case `{label}` event actual_member"
        );
        assert_eq!(
            event.field("refusal_kind"),
            Some(EvmChainFormsSettingsRefusalKind::MemberMismatch.name()),
            "case `{label}` event refusal_kind"
        );
        assert_no_telemetry_secret_leak(label, &captured, secret);
    }
} // admit_settings_refuses_non_evm_member_ahead_of_payload_inspection

/// Covers: CR-09, LC-13, BRANCH-ADMIT-SETTINGS-REFUSE-NON-OBJECT-DOCUMENT
/// Contract: admit_evm_chain_forms_settings refuses all five non-object JSON kinds (including null without hidden defaults) with NonObjectDocument, emits a DEBUG admit_evm_chain_forms_settings span and WARN NonObjectDocument outcome event linked to that span, and never leaks JSON payload values.
/// Arrange: deps, params (Evm), table of all five non-object JSON values built via invalidate_evm_chain_forms_settings_document with secret sentinels inside String and Array, and bounded telemetry capture targeting "concrete_chain_forms_evm::settings".
/// Act: arm telemetry capture and invoke admit_evm_chain_forms_settings on each non-object document.
/// Assert: each row returns Err(NonObjectDocument { actual_kind }), kind == NonObjectDocument, expected_member == Evm, source is None, Display includes actual_kind.name(), Display/Debug omit the secret sentinel, captured telemetry holds one DEBUG span admit_evm_chain_forms_settings (expected_member == "evm", routed_member == "evm", parent_span_id == None, enter_count == 1, exit_count == 1) and one WARN event on "concrete_chain_forms_evm::settings" (expected_member == "evm", refusal_kind == "non_object_document", actual_kind == expected_kind.name()) linked to that span, and all captured span and event fields omit the secret sentinel.
#[test]
fn admit_settings_refuses_all_five_non_object_json_kinds_without_defaults() {
    // Arrange
    let deps = build_evm_chain_forms_settings_deps(EvmChainFormsSettingsDepsOverrides::default());
    let params =
        build_evm_chain_forms_settings_params(EvmChainFormsSettingsParamsOverrides::default());
    let secret = "SECRET_NON_OBJECT_PAYLOAD_SENTINEL";
    let cases = [
        (
            "null_BRANCH-ADMIT-SETTINGS-REFUSE-NON-OBJECT-DOCUMENT",
            serde_json::Value::Null,
            NonObjectJsonKind::Null,
        ),
        (
            "bool_BRANCH-ADMIT-SETTINGS-REFUSE-NON-OBJECT-DOCUMENT",
            serde_json::Value::Bool(false),
            NonObjectJsonKind::Bool,
        ),
        (
            "number_BRANCH-ADMIT-SETTINGS-REFUSE-NON-OBJECT-DOCUMENT",
            serde_json::json!(8453),
            NonObjectJsonKind::Number,
        ),
        (
            "string_BRANCH-ADMIT-SETTINGS-REFUSE-NON-OBJECT-DOCUMENT",
            serde_json::Value::String(secret.to_owned()),
            NonObjectJsonKind::String,
        ),
        (
            "array_BRANCH-ADMIT-SETTINGS-REFUSE-NON-OBJECT-DOCUMENT",
            serde_json::json!([secret, {"nested": secret}]),
            NonObjectJsonKind::Array,
        ),
    ];

    // Act & Assert
    for (label, replacement, expected_kind) in cases {
        let payload = invalidate_evm_chain_forms_settings_document(
            EvmChainFormsSettingsDocumentCorruptions {
                replacement_value: Some(replacement),
                extra_entries: None,
            },
        );
        let guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
            targets: Some(vec![SETTINGS_TELEMETRY_TARGET.to_owned()]),
            max_records: Some(4),
        }));
        let outcome = admit_evm_chain_forms_settings(&deps, params, payload);
        let captured = guard.finish();

        assert_eq!(
            outcome,
            Err(EvmChainFormsSettingsError::NonObjectDocument {
                actual_kind: expected_kind,
            }),
            "case `{label}`"
        );
        let err = outcome.unwrap_err();
        assert_eq!(
            err.kind(),
            EvmChainFormsSettingsRefusalKind::NonObjectDocument,
            "case `{label}`"
        );
        assert_eq!(
            err.expected_member(),
            ChainFormsIdentifier::Evm,
            "case `{label}`"
        );
        assert!(err.source().is_none(), "case `{label}`");
        assert!(
            err.to_string().contains(expected_kind.name()),
            "case `{label}` Display missing kind name"
        );
        assert_no_secret_leak(label, &err, secret);

        let span_id =
            assert_admit_span_captured(label, &captured, ChainFormsIdentifier::Evm.name());
        assert_eq!(
            captured.events.len(),
            1,
            "case `{label}` expected one outcome event"
        );
        let event = &captured.events[0];
        assert_eq!(
            event.target, SETTINGS_TELEMETRY_TARGET,
            "case `{label}` event target"
        );
        assert_eq!(
            event.level,
            tracing::Level::WARN,
            "case `{label}` event level"
        );
        assert_eq!(
            event.parent_span_id,
            Some(span_id),
            "case `{label}` event parent_span_id"
        );
        assert_eq!(
            event.field("expected_member"),
            Some(ChainFormsIdentifier::Evm.name()),
            "case `{label}` event expected_member"
        );
        assert_eq!(
            event.field("refusal_kind"),
            Some(EvmChainFormsSettingsRefusalKind::NonObjectDocument.name()),
            "case `{label}` event refusal_kind"
        );
        assert_eq!(
            event.field("actual_kind"),
            Some(expected_kind.name()),
            "case `{label}` event actual_kind"
        );
        assert_no_telemetry_secret_leak(label, &captured, secret);
    }
} // admit_settings_refuses_all_five_non_object_json_kinds_without_defaults
