//! Unit tests for `admit_plan_document` stages section, stage entries, duplicate stage identities, family/member admission, and stage parameter narrowing.

#![allow(clippy::expect_used)]

use crate::error::{
    ConfigurationRefusalDetail, ConfigurationSectionKind,
    IntakeConfigurationRefusalParamsOverrides, OrchestratorFamilyIdentifier,
    StageIdConstructorParamsOverrides, build_configuration_refusal, build_stage_id,
};

use super::admit_plan_document;
use super::interface::{
    MAX_PLAN_STAGES, MAX_STAGE_PARAMETER_ENTRIES, MAX_STAGE_PARAMETER_LIST_ITEMS,
};
use super::mock::{
    AdmitPlanDocumentDepsOverrides, AdmitPlanDocumentParamsOverrides,
    AdmitPlanDocumentPayloadOverrides, build_admit_plan_document_deps,
    build_admit_plan_document_params, build_admit_plan_document_payload,
};

/// Covers: XA-01@v2, IC-05@v2, BRANCH-INTAKE-STAGES-SECTION-MALFORMED@v2, BRANCH-INTAKE-STAGE-ENTRY-MALFORMED@v2, BRANCH-INTAKE-DUPLICATE-STAGE-ID@v2, BRANCH-INTAKE-UNKNOWN-FAMILY@v2, BRANCH-INTAKE-UNKNOWN-MEMBER@v2
/// Contract: stages section enforces non-empty <=128 array, valid stage object keys and stage_id attribution, unique stage_ids, known family spellings, and known member spellings.
/// Arrange: invalid stages sections, malformed stage entries (before and after stage_id admission), duplicate stage_id, unknown family, and unknown member documents.
/// Act: invoke admit_plan_document across all cases.
/// Assert: every case returns its exact ConfigurationRefusalDetail variant and stage attribution.
#[test]
fn admit_plan_document_enforces_stages_entries_duplicates_family_and_member() {
    // Arrange
    let deps = build_admit_plan_document_deps(AdmitPlanDocumentDepsOverrides::default());
    let params = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides::default());
    let stage_a = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_a".to_owned()),
    });

    let over_stages_json = {
        let entries: Vec<serde_json::Value> = (0..MAX_PLAN_STAGES.saturating_add(1))
            .map(|i| {
                serde_json::json!({
                    "stage_id": format!("stage_{i}"),
                    "family": "chain",
                    "member": "base",
                    "parameters": {}
                })
            })
            .collect();
        serde_json::to_vec(&serde_json::json!({
            "schema_version": "v1",
            "plan_name": "p",
            "stages": entries,
            "edges": []
        }))
        .expect("serialize over-stages")
    };

    let stage_section_cases: Vec<Vec<u8>> = vec![
        br#"{"schema_version":"v1","plan_name":"p","edges":[]}"#.to_vec(),
        br#"{"schema_version":"v1","plan_name":"p","stages":{},"edges":[]}"#.to_vec(),
        br#"{"schema_version":"v1","plan_name":"p","stages":[],"edges":[]}"#.to_vec(),
        over_stages_json,
    ];

    let before_stage_id_cases: [&[u8]; 2] = [
        br#"{"schema_version":"v1","plan_name":"p","stages":[123],"edges":[]}"#,
        br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"BadId","family":"chain","member":"base","parameters":{}}],"edges":[]}"#,
    ];
    let after_stage_id_cases: [&[u8]; 3] = [
        br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{},"extra":1}],"edges":[]}"#,
        br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":1,"member":"base","parameters":{}}],"edges":[]}"#,
        br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":true,"parameters":{}}],"edges":[]}"#,
    ];

    // Act
    let stage_section_outcomes: Vec<_> = stage_section_cases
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
    let before_stage_id_outcomes: Vec<_> = before_stage_id_cases
        .into_iter()
        .map(|raw| {
            admit_plan_document(
                &deps,
                params.clone(),
                build_admit_plan_document_payload(
                    raw,
                    AdmitPlanDocumentPayloadOverrides::default(),
                ),
            )
        })
        .collect();
    let after_stage_id_outcomes: Vec<_> = after_stage_id_cases
        .into_iter()
        .map(|raw| {
            admit_plan_document(
                &deps,
                params.clone(),
                build_admit_plan_document_payload(
                    raw,
                    AdmitPlanDocumentPayloadOverrides::default(),
                ),
            )
        })
        .collect();
    let dup = admit_plan_document(
        &deps,
        params.clone(),
        build_admit_plan_document_payload(
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{}},{"stage_id":"stage_a","family":"clock","member":"os_clock","parameters":{}}],"edges":[]}"#,
            AdmitPlanDocumentPayloadOverrides::default(),
        ),
    );
    let unknown_family = admit_plan_document(
        &deps,
        params.clone(),
        build_admit_plan_document_payload(
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"bogus_fam","member":"base","parameters":{}}],"edges":[]}"#,
            AdmitPlanDocumentPayloadOverrides::default(),
        ),
    );
    let unknown_member = admit_plan_document(
        &deps,
        params,
        build_admit_plan_document_payload(
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"bad_mem","parameters":{}}],"edges":[]}"#,
            AdmitPlanDocumentPayloadOverrides::default(),
        ),
    );

    // Assert
    for result in stage_section_outcomes {
        let refusal = result.expect_err("malformed stages section must fail");
        assert_eq!(
            refusal,
            build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
                detail: Some(ConfigurationRefusalDetail::MalformedStructure {
                    section: ConfigurationSectionKind::Stages,
                    stage_id: None,
                }),
            })
        );
    }

    for result in before_stage_id_outcomes {
        let refusal = result.expect_err("stage entry with invalid stage_id must fail");
        assert_eq!(
            refusal,
            build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
                detail: Some(ConfigurationRefusalDetail::MalformedStructure {
                    section: ConfigurationSectionKind::StageEntry,
                    stage_id: None,
                }),
            })
        );
    }

    for result in after_stage_id_outcomes {
        let refusal =
            result.expect_err("malformed stage entry after stage_id must attribute stage_a");
        assert_eq!(
            refusal,
            build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
                detail: Some(ConfigurationRefusalDetail::MalformedStructure {
                    section: ConfigurationSectionKind::StageEntry,
                    stage_id: Some(stage_a.clone()),
                }),
            })
        );
    }

    assert_eq!(
        dup.expect_err("duplicate stage_id must fail"),
        build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
            detail: Some(ConfigurationRefusalDetail::DuplicateStage {
                stage_id: stage_a.clone(),
            }),
        })
    );
    assert_eq!(
        unknown_family.expect_err("unknown family must fail"),
        build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
            detail: Some(ConfigurationRefusalDetail::UnknownFamily {
                stage_id: Some(stage_a.clone()),
                spelling_byte_length: 9,
            }),
        })
    );
    assert_eq!(
        unknown_member.expect_err("unknown member must fail"),
        build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
            detail: Some(ConfigurationRefusalDetail::UnknownMember {
                stage_id: stage_a,
                family: OrchestratorFamilyIdentifier::Chain,
                spelling_byte_length: 7,
            }),
        })
    );
} // admit_plan_document_enforces_stages_entries_duplicates_family_and_member

/// Covers: XA-01@v2, IC-05@v2, BRANCH-INTAKE-STAGE-PARAMETERS-MALFORMED@v2
/// Contract: stage parameters must be a JSON object of <=64 valid snake-case keys holding only narrowed scalars or <=64-item scalar lists (refusing missing, non-object, floats, null, nested objects, nested arrays, control-byte strings, or over-length lists) with StageParameters attribution.
/// Arrange: ten documents violating every parameter-narrowing invariant on stage_a.
/// Act: invoke admit_plan_document on every case.
/// Assert: every case returns MalformedStructure { section: StageParameters, stage_id: Some(stage_a) }.
#[test]
fn admit_plan_document_refuses_malformed_stage_parameters() {
    // Arrange
    let deps = build_admit_plan_document_deps(AdmitPlanDocumentDepsOverrides::default());
    let params = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides::default());
    let stage_a = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_a".to_owned()),
    });

    let mut over_keys = serde_json::Map::new();
    for i in 0..MAX_STAGE_PARAMETER_ENTRIES.saturating_add(1) {
        over_keys.insert(format!("k_{i}"), serde_json::Value::Bool(true));
    }
    let over_list: Vec<serde_json::Value> = (0..MAX_STAGE_PARAMETER_LIST_ITEMS.saturating_add(1))
        .map(|i| serde_json::Value::Number(u64::try_from(i).expect("fits u64").into()))
        .collect();

    let cases: Vec<Vec<u8>> = vec![
        br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base"}],"edges":[]}"#.to_vec(),
        br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":[]}],"edges":[]}"#.to_vec(),
        serde_json::to_vec(&serde_json::json!({"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":over_keys}],"edges":[]})).expect("serialize"),
        br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{"bad-key":1}}],"edges":[]}"#.to_vec(),
        br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{"rate":1.25}}],"edges":[]}"#.to_vec(),
        br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{"x":null}}],"edges":[]}"#.to_vec(),
        br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{"nested":{}}}],"edges":[]}"#.to_vec(),
        br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{"arr":[[]]}}],"edges":[]}"#.to_vec(),
        br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{"txt":"bad\u0001text"}}],"edges":[]}"#.to_vec(),
        serde_json::to_vec(&serde_json::json!({"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"stage_a","family":"chain","member":"base","parameters":{"items":over_list}}],"edges":[]})).expect("serialize"),
    ];

    // Act
    let outcomes: Vec<_> = cases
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

    // Assert
    for result in outcomes {
        let refusal = result.expect_err("malformed stage parameters must fail");
        assert_eq!(
            refusal,
            build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
                detail: Some(ConfigurationRefusalDetail::MalformedStructure {
                    section: ConfigurationSectionKind::StageParameters,
                    stage_id: Some(stage_a.clone()),
                }),
            })
        );
    }
} // admit_plan_document_refuses_malformed_stage_parameters
