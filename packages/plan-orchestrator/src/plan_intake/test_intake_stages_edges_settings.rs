//! Unit tests for `admit_plan_document` edges, `member_settings`, full admission, and `AdmittedPlanDocument` accessors.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use chain_port::ledger_views::ChainIdentifier;
use clock_port::declaration::ClockIdentifier;
use protocol_products::compatibility_suite::{
    SuiteCanonicalCodecIdentifier, SuiteChainFormsIdentifier, SuiteEnvelopeConstructionIdentifier,
    SuiteHashToScalarIdentifier, SuiteKdfIdentifier, SuiteKemConstructionIdentifier,
    SuitePayloadCipherIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};

use crate::error::{
    ConfigurationRefusalDetail, ConfigurationSectionKind,
    IntakeConfigurationRefusalParamsOverrides, SlotNameConstructorParamsOverrides,
    StageIdConstructorParamsOverrides, build_configuration_refusal, build_slot_name,
    build_stage_id,
};

use super::admit_plan_document;
use super::interface::{
    MAX_MEMBER_SETTINGS_ENTRY_COUNT, MAX_MEMBER_SETTINGS_NESTING_DEPTH,
    MAX_MEMBER_SETTINGS_SECTIONS, MAX_PLAN_EDGES, PlanDocumentVersion,
};
use super::interface_document::{
    AdmitPlanDocumentFn, NarrowedPlanScalar, NarrowedPlanValue, NarrowedSettingsValue,
    PlanCompatibilityReleaseBinding,
};
use super::interface_selection::AdmittedMemberSelection;
use super::mock::{
    AdmitPlanDocumentDepsOverrides, AdmitPlanDocumentParamsOverrides,
    AdmitPlanDocumentPayloadOverrides, AdmittedPlanCompatibilityBindingOverrides,
    AdmittedPlanDocumentOverrides, AdmittedPlanEdgeOverrides, AdmittedPlanStageOverrides,
    BoundedPlanTextConstructorParamsOverrides, PlanNameConstructorParamsOverrides,
    StageParameterKeyConstructorParamsOverrides, build_admit_plan_document_deps,
    build_admit_plan_document_params, build_admit_plan_document_payload,
    build_admitted_plan_compatibility_binding, build_admitted_plan_document,
    build_admitted_plan_edge, build_admitted_plan_stage, build_bounded_plan_text, build_plan_name,
    build_stage_parameter_key, mock_admit_plan_document,
};
use super::mock_render::render_admitted_plan_document_json_for_test;

/// Covers: XA-01@v2, IC-05@v2, BRANCH-INTAKE-EDGES-SECTION-MALFORMED-OR-DUPLICATE-TARGET@v2, BRANCH-INTAKE-EDGE-ENTRY-MALFORMED@v2
/// Contract: edges section must be a <=512 array of valid 4-key edge objects with unique (to_stage, to_input_slot) targets, refusing malformed collections/duplicates with Edges and malformed entries with EdgeEntry.
/// Arrange: missing/non-array/over-ceiling/duplicate-target edges and malformed edge entries (non-object, unknown key, invalid StageId, invalid SlotName).
/// Act: invoke admit_plan_document on every case.
/// Assert: each case returns exact Edges or EdgeEntry MalformedStructure refusal with expected stage_id attribution.
#[test]
fn admit_plan_document_enforces_edges_section_entries_and_unique_input_targets() {
    // Arrange
    let deps = build_admit_plan_document_deps(AdmitPlanDocumentDepsOverrides::default());
    let params = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides::default());
    let stage_b = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_b".to_owned()),
    });

    let over_edges: Vec<serde_json::Value> = (0..MAX_PLAN_EDGES.saturating_add(1))
        .map(|i| {
            serde_json::json!({
                "from_stage": "stage_a",
                "from_output_slot": "out_0",
                "to_stage": "stage_b",
                "to_input_slot": format!("in_{i}")
            })
        })
        .collect();
    let over_edges_json = serde_json::to_vec(&serde_json::json!({
        "schema_version": "v1",
        "plan_name": "p",
        "stages": [{"stage_id": "stage_a", "family": "chain", "member": "base", "parameters": {}}],
        "edges": over_edges
    }))
    .expect("serialize over-edges");

    let edges_section_cases = [
        br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{}}]}"#.to_vec(),
        br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{}}],"edges":{}}"#.to_vec(),
        over_edges_json,
    ];
    let edge_entry_cases: [(&[u8], Option<crate::error::StageId>); 4] = [
        (
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{}}],"edges":["not_obj"]}"#,
            None,
        ),
        (
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{}}],"edges":[{"from_stage":"stage_a","from_output_slot":"o","to_stage":"BadStage","to_input_slot":"i"}]}"#,
            None,
        ),
        (
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{}}],"edges":[{"from_stage":"stage_a","from_output_slot":"o","to_stage":"stage_b","to_input_slot":"i","extra":1}]}"#,
            Some(stage_b.clone()),
        ),
        (
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{}}],"edges":[{"from_stage":"stage_a","from_output_slot":"o","to_stage":"stage_b","to_input_slot":"BadSlot"}]}"#,
            Some(stage_b.clone()),
        ),
    ];

    // Act
    let edges_section_outcomes: Vec<_> = edges_section_cases
        .into_iter()
        .map(|raw| {
            admit_plan_document(
                &deps,
                params.clone(),
                build_admit_plan_document_payload(
                    &raw,
                    AdmitPlanDocumentPayloadOverrides::default(),
                ),
            )
        })
        .collect();
    let dup_target = admit_plan_document(
        &deps,
        params.clone(),
        build_admit_plan_document_payload(
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{}}],"edges":[{"from_stage":"stage_a","from_output_slot":"o1","to_stage":"stage_b","to_input_slot":"slot_in"},{"from_stage":"stage_a","from_output_slot":"o2","to_stage":"stage_b","to_input_slot":"slot_in"}]}"#,
            AdmitPlanDocumentPayloadOverrides::default(),
        ),
    );
    let edge_entry_outcomes: Vec<_> = edge_entry_cases
        .into_iter()
        .map(|(raw, expected_stage)| {
            (
                expected_stage,
                admit_plan_document(
                    &deps,
                    params.clone(),
                    build_admit_plan_document_payload(
                        raw,
                        AdmitPlanDocumentPayloadOverrides::default(),
                    ),
                ),
            )
        })
        .collect();

    // Assert
    for result in edges_section_outcomes {
        let refusal = result.expect_err("malformed edges collection must fail");
        assert_eq!(
            refusal,
            build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
                detail: Some(ConfigurationRefusalDetail::MalformedStructure {
                    section: ConfigurationSectionKind::Edges,
                    stage_id: None,
                }),
            })
        );
    }

    assert_eq!(
        dup_target.expect_err("duplicate (to_stage, to_input_slot) target must fail"),
        build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
            detail: Some(ConfigurationRefusalDetail::MalformedStructure {
                section: ConfigurationSectionKind::Edges,
                stage_id: Some(stage_b),
            }),
        })
    );

    for (expected_stage, result) in edge_entry_outcomes {
        let refusal = result.expect_err("malformed edge entry must fail");
        assert_eq!(
            refusal,
            build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
                detail: Some(ConfigurationRefusalDetail::MalformedStructure {
                    section: ConfigurationSectionKind::EdgeEntry,
                    stage_id: expected_stage,
                }),
            })
        );
    }
} // admit_plan_document_enforces_edges_section_entries_and_unique_input_targets

/// Covers: XA-01@v2, BRANCH-INTAKE-MEMBER-SETTINGS-MALFORMED@v2
/// Contract: optional member_settings enforces object shape, <=128 sections, valid StageId keys, <=64 entries per object, nesting depth <=4, valid StageParameterKey keys, and narrowed scalars/lists only.
/// Arrange: invalid member_settings documents covering non-object root, >128 sections, invalid StageId key, non-object stage settings, >64 keys, depth 5, invalid key, float, null, nested array, and control-byte text.
/// Act: invoke admit_plan_document on every document.
/// Assert: every document returns MalformedStructure { section: MemberSettings, stage_id } with expected stage attribution.
#[test]
fn admit_plan_document_refuses_malformed_and_over_deep_member_settings() {
    // Arrange
    let deps = build_admit_plan_document_deps(AdmitPlanDocumentDepsOverrides::default());
    let params = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides::default());
    let stage_a = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_a".to_owned()),
    });

    let mut over_sections = serde_json::Map::new();
    for i in 0..MAX_MEMBER_SETTINGS_SECTIONS.saturating_add(1) {
        over_sections.insert(format!("stage_{i}"), serde_json::json!({}));
    }
    let mut over_entries = serde_json::Map::new();
    for i in 0..MAX_MEMBER_SETTINGS_ENTRY_COUNT.saturating_add(1) {
        over_entries.insert(format!("k_{i}"), serde_json::Value::Bool(false));
    }
    let mut depth_five = serde_json::Value::Number(1_u64.into());
    for _ in 0..MAX_MEMBER_SETTINGS_NESTING_DEPTH.saturating_add(1) {
        let mut obj = serde_json::Map::new();
        obj.insert("d".to_owned(), depth_five);
        depth_five = serde_json::Value::Object(obj);
    }

    let cases: Vec<(Vec<u8>, Option<crate::error::StageId>)> = vec![
        (
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{}}],"edges":[],"member_settings":[]}"#.to_vec(),
            None,
        ),
        (
            serde_json::to_vec(&serde_json::json!({"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{}}],"edges":[],"member_settings":over_sections})).expect("serialize"),
            None,
        ),
        (
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{}}],"edges":[],"member_settings":{"BadStage":{}}}"#.to_vec(),
            None,
        ),
        (
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{}}],"edges":[],"member_settings":{"stage_a":123}}"#.to_vec(),
            Some(stage_a.clone()),
        ),
        (
            serde_json::to_vec(&serde_json::json!({"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{}}],"edges":[],"member_settings":{"stage_a":over_entries}})).expect("serialize"),
            Some(stage_a.clone()),
        ),
        (
            serde_json::to_vec(&serde_json::json!({"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{}}],"edges":[],"member_settings":{"stage_a":depth_five}})).expect("serialize"),
            Some(stage_a.clone()),
        ),
        (
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{}}],"edges":[],"member_settings":{"stage_a":{"bad-key":1}}}"#.to_vec(),
            Some(stage_a.clone()),
        ),
        (
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{}}],"edges":[],"member_settings":{"stage_a":{"f":2.5}}}"#.to_vec(),
            Some(stage_a.clone()),
        ),
        (
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{}}],"edges":[],"member_settings":{"stage_a":{"n":null}}}"#.to_vec(),
            Some(stage_a.clone()),
        ),
        (
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{}}],"edges":[],"member_settings":{"stage_a":{"arr":[[]]}}}"#.to_vec(),
            Some(stage_a.clone()),
        ),
        (
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{}}],"edges":[],"member_settings":{"stage_a":{"s":"ok\u0000"}}}"#.to_vec(),
            Some(stage_a),
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(raw, expected_stage)| {
            (
                expected_stage,
                admit_plan_document(
                    &deps,
                    params.clone(),
                    build_admit_plan_document_payload(
                        &raw,
                        AdmitPlanDocumentPayloadOverrides::default(),
                    ),
                ),
            )
        })
        .collect();

    // Assert
    for (expected_stage, result) in outcomes {
        let refusal = result.expect_err("malformed member_settings must fail");
        assert_eq!(
            refusal,
            build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
                detail: Some(ConfigurationRefusalDetail::MalformedStructure {
                    section: ConfigurationSectionKind::MemberSettings,
                    stage_id: expected_stage,
                }),
            })
        );
    }
} // admit_plan_document_refuses_malformed_and_over_deep_member_settings

/// Covers: XA-01@v2, IC-05@v2, IC-09@v2, BRANCH-INTAKE-ADMITTED@v2, BRANCH-ADMITTED-PLAN-ACCESSORS
/// Contract: admit_plan_document narrows a full v1 plan document (with hybrid compatibility_suite, all scalar variants including negative ints, scalar lists, multi-stage edges, and depth-4 member_settings) into AdmittedPlanDocument whose accessors expose every field accurately.
/// Arrange: an AdmittedPlanDocument built with hybrid compatibility_suite, two stages with Bool/UnsignedInt/SignedInt/Text/ScalarList parameters, one edge, and depth-4 member_settings, rendered to canonical JSON.
/// Act: invoke admit_plan_document via AdmitPlanDocumentFn, invoke mock_admit_plan_document via AdmitPlanDocumentFn, and query every accessor on the admitted document.
/// Assert: mock_admit_plan_document returns the default built AdmittedPlanDocument; admitted_byte_length matches raw byte length, and schema_version/plan_name/compatibility_suite/stages/stage/edges/member_settings/member_settings_for_stage match expected narrowed values identically.
#[test]
fn admit_plan_document_narrows_full_plan_and_exposes_validated_accessors() {
    // Arrange
    let stage_a_id = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_chain".to_owned()),
    });
    let stage_b_id = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_clock".to_owned()),
    });
    let missing_stage_id = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_absent".to_owned()),
    });

    let mut stage_a_params = BTreeMap::new();
    stage_a_params.insert(
        build_stage_parameter_key(StageParameterKeyConstructorParamsOverrides {
            raw: Some("enabled".to_owned()),
        }),
        NarrowedPlanValue::Scalar(NarrowedPlanScalar::Bool(true)),
    );
    stage_a_params.insert(
        build_stage_parameter_key(StageParameterKeyConstructorParamsOverrides {
            raw: Some("confirmations".to_owned()),
        }),
        NarrowedPlanValue::Scalar(NarrowedPlanScalar::UnsignedInt(12)),
    );
    stage_a_params.insert(
        build_stage_parameter_key(StageParameterKeyConstructorParamsOverrides {
            raw: Some("clock_skew_offset".to_owned()),
        }),
        NarrowedPlanValue::Scalar(NarrowedPlanScalar::SignedInt(-5)),
    );
    stage_a_params.insert(
        build_stage_parameter_key(StageParameterKeyConstructorParamsOverrides {
            raw: Some("tags".to_owned()),
        }),
        NarrowedPlanValue::ScalarList(vec![
            NarrowedPlanScalar::Text(build_bounded_plan_text(
                BoundedPlanTextConstructorParamsOverrides {
                    raw: Some("alpha".to_owned()),
                },
            )),
            NarrowedPlanScalar::UnsignedInt(0),
            NarrowedPlanScalar::SignedInt(-1),
        ]),
    );

    let stage_a = build_admitted_plan_stage(AdmittedPlanStageOverrides {
        stage_id: Some(stage_a_id.clone()),
        selection: Some(AdmittedMemberSelection::Chain(ChainIdentifier::ChainPq)),
        parameters: Some(stage_a_params),
    });
    let stage_b = build_admitted_plan_stage(AdmittedPlanStageOverrides {
        stage_id: Some(stage_b_id.clone()),
        selection: Some(AdmittedMemberSelection::Clock(ClockIdentifier::OsClock)),
        parameters: Some(BTreeMap::new()),
    });
    let mut stages = BTreeMap::new();
    stages.insert(stage_a_id.clone(), stage_a.clone());
    stages.insert(stage_b_id.clone(), stage_b.clone());

    let edge = build_admitted_plan_edge(AdmittedPlanEdgeOverrides {
        from_stage: Some(stage_a_id.clone()),
        from_output_slot: Some(build_slot_name(SlotNameConstructorParamsOverrides {
            raw: Some("chain_ref".to_owned()),
        })),
        to_stage: Some(stage_b_id.clone()),
        to_input_slot: Some(build_slot_name(SlotNameConstructorParamsOverrides {
            raw: Some("reference_in".to_owned()),
        })),
    });
    let mut edges = BTreeSet::new();
    edges.insert(edge);

    // Depth-4 member_settings (level 1 -> level 2 -> level 3 -> level 4 scalar)
    let level_4_key = build_stage_parameter_key(StageParameterKeyConstructorParamsOverrides {
        raw: Some("leaf".to_owned()),
    });
    let nested_key = build_stage_parameter_key(StageParameterKeyConstructorParamsOverrides {
        raw: Some("nested".to_owned()),
    });
    let mut level_4 = BTreeMap::new();
    level_4.insert(
        level_4_key,
        NarrowedSettingsValue::Scalar(NarrowedPlanScalar::UnsignedInt(42)),
    );
    let mut level_3 = BTreeMap::new();
    level_3.insert(nested_key.clone(), NarrowedSettingsValue::Object(level_4));
    let mut level_2 = BTreeMap::new();
    level_2.insert(nested_key.clone(), NarrowedSettingsValue::Object(level_3));
    let mut level_1 = BTreeMap::new();
    level_1.insert(nested_key, NarrowedSettingsValue::Object(level_2));
    let mut member_settings = BTreeMap::new();
    member_settings.insert(stage_a_id.clone(), level_1.clone());

    let compat =
        build_admitted_plan_compatibility_binding(AdmittedPlanCompatibilityBindingOverrides {
            release_binding: Some(
                PlanCompatibilityReleaseBinding::PostQuantumOnlyHybridDualCombiner {
                    hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
                    target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
                },
            ),
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            kem: Some(SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1),
            envelope: Some(SuiteEnvelopeConstructionIdentifier::AlternativeDDualMlweElGamal),
            proof: Some(SuiteProofConstructionIdentifier::AlternativeDDualLnp22Schnorr),
            payload_cipher: Some(SuitePayloadCipherIdentifier::Aes256Ctr),
            kdf: Some(SuiteKdfIdentifier::Kmac256),
            canonical_codec: Some(SuiteCanonicalCodecIdentifier::EvmAbi),
        });

    let expected_plan_name = build_plan_name(PlanNameConstructorParamsOverrides {
        raw: Some("daemon_self_host-v1".to_owned()),
    });
    let template = build_admitted_plan_document(AdmittedPlanDocumentOverrides {
        admitted_byte_length: None,
        schema_version: Some(PlanDocumentVersion::V1),
        plan_name: Some(expected_plan_name.clone()),
        compatibility_suite: Some(Some(compat)),
        stages: Some(stages.clone()),
        edges: Some(edges.clone()),
        member_settings: Some(member_settings.clone()),
    });
    let raw_json = render_admitted_plan_document_json_for_test(&template);

    let deps = build_admit_plan_document_deps(AdmitPlanDocumentDepsOverrides::default());
    let params = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides::default());
    let payload = build_admit_plan_document_payload(
        raw_json.as_bytes(),
        AdmitPlanDocumentPayloadOverrides::default(),
    );
    let entrypoint: AdmitPlanDocumentFn = admit_plan_document;
    let mock_entrypoint: AdmitPlanDocumentFn = mock_admit_plan_document;

    // Act
    let admitted =
        entrypoint(&deps, params.clone(), payload).expect("canonical v1 plan must admit");
    let mock_admitted =
        mock_entrypoint(&deps, params, payload).expect("mock_admit_plan_document returns defaults");

    // Assert
    assert_eq!(
        mock_admitted,
        build_admitted_plan_document(AdmittedPlanDocumentOverrides::default())
    );
    assert_eq!(
        admitted.admitted_byte_length().actual_byte_length(),
        raw_json.len()
    );
    assert_eq!(admitted.schema_version(), PlanDocumentVersion::V1);
    assert_eq!(admitted.plan_name(), &expected_plan_name);
    assert_eq!(admitted.compatibility_suite(), Some(compat));
    assert_eq!(admitted.stages(), &stages);
    assert_eq!(admitted.stage(&stage_a_id), Some(&stage_a));
    assert_eq!(admitted.stage(&stage_b_id), Some(&stage_b));
    assert_eq!(admitted.stage(&missing_stage_id), None);
    assert_eq!(admitted.edges(), &edges);
    assert_eq!(admitted.member_settings(), &member_settings);
    assert_eq!(
        admitted.member_settings_for_stage(&stage_a_id),
        Some(&level_1)
    );
    assert_eq!(admitted.member_settings_for_stage(&stage_b_id), None);
} // admit_plan_document_narrows_full_plan_and_exposes_validated_accessors
