//! Persisted regression fixtures and `proptest`-backed shrinking malformed-intake generators for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use proptest::prelude::{BoxedStrategy, Just, Strategy, prop_oneof};
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use serde_json::{Map, Value};

use crate::error::OrchestratorFamilyIdentifier;

use super::interface::{
    MAX_MEMBER_SETTINGS_NESTING_DEPTH, MAX_PLAN_EDGES, MAX_PLAN_STAGES,
    MAX_STAGE_PARAMETER_ENTRIES, MAX_STAGE_PARAMETER_LIST_ITEMS, MIN_PLAN_DOCUMENT_BYTE_CEILING,
};
use super::interface_document::AdmitPlanDocumentParams;
use super::mock::{
    AdmitPlanDocumentParamsOverrides, AdmittedPlanDocumentOverrides,
    PlanDocumentByteCeilingParamsOverrides, build_admit_plan_document_params,
    build_admitted_plan_document, build_plan_document_byte_ceiling,
};
use super::mock_render::render_admitted_plan_document_json_for_test;

const PERSISTED_REGRESSION_DIRECTORY: &str = "proptest-regressions";
const MALFORMED_SEEDED_SAMPLES: usize = 32;

/// Paired admission parameters and malformed raw bytes emitted by [`generate_malformed_plan_document_inputs`] and [`malformed_plan_document_input_strategy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MalformedPlanDocumentInput {
    /// Short deterministic label naming the malformed intake case.
    pub label: String,
    /// Caller admission parameters paired with `raw_bytes`.
    pub params: AdmitPlanDocumentParams,
    /// Raw untrusted byte slice expected to be refused by [`super::admit_plan_document`].
    pub raw_bytes: Vec<u8>,
}

/// Returns the `proptest` configuration persisting reduced regressions alongside this folder.
#[must_use]
pub(super) fn plan_intake_proptest_config(source_file: &'static str) -> Config {
    Config {
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            PERSISTED_REGRESSION_DIRECTORY,
        ))),
        source_file: Some(source_file),
        ..Config::default()
    }
}

fn derive_chacha_seed(seed: u64, domain_byte: u8) -> [u8; 32] {
    let le = seed.to_le_bytes();
    let mut out = [0_u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let lane = le[idx.checked_rem(8).unwrap_or(0)];
        let offset = u8::try_from(idx).expect("32-byte seed index fits in u8");
        *slot = lane ^ domain_byte.wrapping_add(offset.wrapping_mul(0x9E));
    }
    if out == [0_u8; 32] {
        out[0] = 0x5A;
    }
    out
}

fn minimal_valid_json_value() -> Map<String, Value> {
    let doc = build_admitted_plan_document(AdmittedPlanDocumentOverrides::default());
    let text = render_admitted_plan_document_json_for_test(&doc);
    let parsed = serde_json::from_str::<Value>(&text).expect("rendered document is valid JSON");
    parsed
        .as_object()
        .cloned()
        .expect("rendered plan document root is always a JSON object")
}

fn build_deep_settings_json(depth: usize) -> Value {
    let mut current = Value::Number(1_u64.into());
    for _ in 0..depth {
        let mut obj = Map::new();
        obj.insert("nested".to_owned(), current);
        current = Value::Object(obj);
    }
    current
}

/// Persisted minimal malformed-intake regression fixtures replayed ahead of seeded generators on every test run and fuzz target startup.
#[must_use]
pub fn persisted_plan_intake_regression_inputs() -> Vec<MalformedPlanDocumentInput> {
    let standard = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides::default());
    let min_ceiling = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides {
        byte_ceiling: Some(build_plan_document_byte_ceiling(
            PlanDocumentByteCeilingParamsOverrides {
                max_bytes: Some(MIN_PLAN_DOCUMENT_BYTE_CEILING),
            },
        )),
        admitted_versions: None,
    });
    let empty_versions = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides {
        byte_ceiling: None,
        admitted_versions: Some(BTreeSet::new()),
    });

    let mut over_stages = minimal_valid_json_value();
    let too_many_stages: Vec<Value> = (0..MAX_PLAN_STAGES.saturating_add(1))
        .map(|i| {
            serde_json::json!({
                "stage_id": format!("stage_{i}"),
                "family": "chain",
                "member": "base",
                "parameters": {}
            })
        })
        .collect();
    over_stages.insert("stages".to_owned(), Value::Array(too_many_stages));

    let mut over_edges = minimal_valid_json_value();
    let too_many_edges: Vec<Value> = (0..MAX_PLAN_EDGES.saturating_add(1))
        .map(|i| {
            serde_json::json!({
                "from_stage": "stage_alpha",
                "from_output_slot": "out_slot",
                "to_stage": "stage_beta",
                "to_input_slot": format!("in_{i}")
            })
        })
        .collect();
    over_edges.insert("edges".to_owned(), Value::Array(too_many_edges));

    let mut over_params = minimal_valid_json_value();
    let mut big_params = Map::new();
    for i in 0..MAX_STAGE_PARAMETER_ENTRIES.saturating_add(1) {
        big_params.insert(format!("k_{i}"), Value::Bool(true));
    }
    over_params.insert(
        "stages".to_owned(),
        serde_json::json!([{
            "stage_id": "stage_alpha",
            "family": "chain",
            "member": "base",
            "parameters": Value::Object(big_params)
        }]),
    );

    let mut over_list = minimal_valid_json_value();
    let big_list: Vec<Value> = (0..MAX_STAGE_PARAMETER_LIST_ITEMS.saturating_add(1))
        .map(|i| Value::Number(u64::try_from(i).expect("index fits in u64").into()))
        .collect();
    over_list.insert(
        "stages".to_owned(),
        serde_json::json!([{
            "stage_id": "stage_alpha",
            "family": "chain",
            "member": "base",
            "parameters": { "items": big_list }
        }]),
    );

    let mut deep_settings = minimal_valid_json_value();
    let mut settings_root = Map::new();
    settings_root.insert(
        "stage_alpha".to_owned(),
        build_deep_settings_json(MAX_MEMBER_SETTINGS_NESTING_DEPTH.saturating_add(1)),
    );
    deep_settings.insert("member_settings".to_owned(), Value::Object(settings_root));

    vec![
        MalformedPlanDocumentInput {
            label: "oversized_past_minimum_ceiling".to_owned(),
            params: min_ceiling,
            raw_bytes: vec![b' '; MIN_PLAN_DOCUMENT_BYTE_CEILING.saturating_add(1)],
        },
        MalformedPlanDocumentInput {
            label: "invalid_utf8_bytes".to_owned(),
            params: standard.clone(),
            raw_bytes: vec![0xFF, 0xFE, 0xFD],
        },
        MalformedPlanDocumentInput {
            label: "unicode_escaped_duplicate_root_key".to_owned(),
            params: standard.clone(),
            raw_bytes: br#"{"schema_version":"v1","\u0073chema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#.to_vec(),
        },
        MalformedPlanDocumentInput {
            label: "missing_schema_version".to_owned(),
            params: standard.clone(),
            raw_bytes: br#"{"plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#.to_vec(),
        },
        MalformedPlanDocumentInput {
            label: "schema_version_not_in_admitted_set".to_owned(),
            params: empty_versions,
            raw_bytes: br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#.to_vec(),
        },
        MalformedPlanDocumentInput {
            label: "unknown_root_field".to_owned(),
            params: standard.clone(),
            raw_bytes: br#"{"schema_version":"v1","plan_name":"p","extra":1,"stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#.to_vec(),
        },
        MalformedPlanDocumentInput {
            label: "empty_stages_array".to_owned(),
            params: standard.clone(),
            raw_bytes: br#"{"schema_version":"v1","plan_name":"p","stages":[],"edges":[]}"#.to_vec(),
        },
        MalformedPlanDocumentInput {
            label: "over_ceiling_stages".to_owned(),
            params: standard.clone(),
            raw_bytes: serde_json::to_vec(&Value::Object(over_stages)).expect("serialize"),
        },
        MalformedPlanDocumentInput {
            label: "duplicate_stage_id".to_owned(),
            params: standard.clone(),
            raw_bytes: br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"dup","family":"chain","member":"base","parameters":{}},{"stage_id":"dup","family":"clock","member":"os_clock","parameters":{}}],"edges":[]}"#.to_vec(),
        },
        MalformedPlanDocumentInput {
            label: "unknown_family_spelling".to_owned(),
            params: standard.clone(),
            raw_bytes: br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","family":"no_such_family","member":"base","parameters":{}}],"edges":[]}"#.to_vec(),
        },
        MalformedPlanDocumentInput {
            label: "unknown_member_spelling".to_owned(),
            params: standard.clone(),
            raw_bytes: br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"no_such_member","parameters":{}}],"edges":[]}"#.to_vec(),
        },
        MalformedPlanDocumentInput {
            label: "stage_parameters_over_max_entries".to_owned(),
            params: standard.clone(),
            raw_bytes: serde_json::to_vec(&Value::Object(over_params)).expect("serialize"),
        },
        MalformedPlanDocumentInput {
            label: "stage_parameters_over_max_list".to_owned(),
            params: standard.clone(),
            raw_bytes: serde_json::to_vec(&Value::Object(over_list)).expect("serialize"),
        },
        MalformedPlanDocumentInput {
            label: "edges_over_max_count".to_owned(),
            params: standard.clone(),
            raw_bytes: serde_json::to_vec(&Value::Object(over_edges)).expect("serialize"),
        },
        MalformedPlanDocumentInput {
            label: "duplicate_edge_input_target".to_owned(),
            params: standard.clone(),
            raw_bytes: br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"a","family":"chain","member":"base","parameters":{}}],"edges":[{"from_stage":"a","from_output_slot":"o1","to_stage":"b","to_input_slot":"in_a"},{"from_stage":"a","from_output_slot":"o2","to_stage":"b","to_input_slot":"in_a"}]}"#.to_vec(),
        },
        MalformedPlanDocumentInput {
            label: "incompatible_pq_only_classical_suite".to_owned(),
            params: standard.clone(),
            raw_bytes: br#"{"schema_version":"v1","plan_name":"p","compatibility_suite":{"release_set_form":"release_compatibility_set_pq_only","statement_form":"compatibility_statement_classical_pairing_launch","chain_forms":"evm","kem":"bb1_depth_one","envelope":"pairing_elgamal","proof":"schnorr_fs","payload_cipher":"aes_256_ctr","kdf":"blake3_keyed","canonical_codec":"evm_abi","hash_to_scalar":"keccak256","target_group_encoding":"bls12_381_cfrg_eip2537_fp12_be"},"stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#.to_vec(),
        },
        MalformedPlanDocumentInput {
            label: "member_settings_exceeds_nesting_depth".to_owned(),
            params: standard,
            raw_bytes: serde_json::to_vec(&Value::Object(deep_settings)).expect("serialize"),
        },
    ]
}

/// Shrinking `proptest` strategy emitting malformed plan-document inputs across every refusal category and all `46` families.
pub fn malformed_plan_document_input_strategy() -> BoxedStrategy<MalformedPlanDocumentInput> {
    let standard = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides::default());

    let oversized = (MIN_PLAN_DOCUMENT_BYTE_CEILING..=256_usize).prop_map(|ceiling| {
        let params = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides {
            byte_ceiling: Some(build_plan_document_byte_ceiling(
                PlanDocumentByteCeilingParamsOverrides {
                    max_bytes: Some(ceiling),
                },
            )),
            admitted_versions: None,
        });
        MalformedPlanDocumentInput {
            label: "strategy_oversized".to_owned(),
            params,
            raw_bytes: vec![b'x'; ceiling.saturating_add(1)],
        }
    });

    let invalid_syntax = prop_oneof![
        Just(vec![0xFF_u8, 0xFE_u8]),
        Just(b"{".to_vec()),
        Just(b"{\"schema_version\":".to_vec()),
        Just(b"not json".to_vec()),
    ]
    .prop_map({
        let params = standard.clone();
        move |raw_bytes| MalformedPlanDocumentInput {
            label: "strategy_invalid_syntax".to_owned(),
            params: params.clone(),
            raw_bytes,
        }
    });

    let duplicate_keys = prop_oneof![
        Just(
            br#"{"schema_version":"v1","schema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#
                .to_vec()
        ),
        Just(
            br#"{"schema_version":"v1","\u0070lan_name":"p","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#
                .to_vec()
        ),
        Just(
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{"a":1,"\u0061":2}}],"edges":[]}"#
                .to_vec()
        ),
    ]
    .prop_map({
        let params = standard.clone();
        move |raw_bytes| MalformedPlanDocumentInput {
            label: "strategy_duplicate_key".to_owned(),
            params: params.clone(),
            raw_bytes,
        }
    });

    let unknown_member_all_families =
        (0_usize..OrchestratorFamilyIdentifier::ALL.len()).prop_map({
            let params = standard.clone();
            move |family_idx| {
                let family = OrchestratorFamilyIdentifier::ALL[family_idx];
                let json = serde_json::json!({
                    "schema_version": "v1",
                    "plan_name": "p",
                    "stages": [{
                        "stage_id": "stage_x",
                        "family": family.name(),
                        "member": "unrecognized_member_xyz",
                        "parameters": {}
                    }],
                    "edges": []
                });
                MalformedPlanDocumentInput {
                    label: format!("strategy_unknown_member_{}", family.name()),
                    params: params.clone(),
                    raw_bytes: serde_json::to_vec(&json).expect("serialize unknown-member sample"),
                }
            }
        });

    let malformed_values = prop_oneof![
        Just(
            br#"{"schema_version":123,"plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#
                .to_vec()
        ),
        Just(
            br#"{"schema_version":"v2","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#
                .to_vec()
        ),
        Just(
            br#"{"schema_version":"v1","plan_name":"BadUpper","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#
                .to_vec()
        ),
        Just(
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{"f":1.5}}],"edges":[]}"#
                .to_vec()
        ),
        Just(
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{"n":null}}],"edges":[]}"#
                .to_vec()
        ),
        Just(
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{"o":{}}}],"edges":[]}"#
                .to_vec()
        ),
        Just(
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{"s":"a\u0007b"}}],"edges":[]}"#
                .to_vec()
        ),
        Just(
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[{"from_stage":"a","from_output_slot":"BadSlot","to_stage":"b","to_input_slot":"ok"}]}"#
                .to_vec()
        ),
        Just(
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[],"member_settings":{"s":{"k":[[]]}}}"#
                .to_vec()
        ),
    ]
    .prop_map(move |raw_bytes| MalformedPlanDocumentInput {
        label: "strategy_malformed_value".to_owned(),
        params: standard.clone(),
        raw_bytes,
    });

    prop_oneof![
        oversized,
        invalid_syntax,
        duplicate_keys,
        unknown_member_all_families,
        malformed_values,
    ]
    .boxed()
}

/// Generates deterministic malformed plan-document inputs starting with persisted regression fixtures followed by seeded `proptest` samples.
#[must_use]
pub fn generate_malformed_plan_document_inputs(seed: u64) -> Vec<MalformedPlanDocumentInput> {
    let mut samples = persisted_plan_intake_regression_inputs();
    let strategy = malformed_plan_document_input_strategy();
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &derive_chacha_seed(seed, 0x31));
    let mut runner = TestRunner::new_with_rng(plan_intake_proptest_config(file!()), rng);
    for _ in 0..MALFORMED_SEEDED_SAMPLES {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("malformed plan document strategy generates deterministic sample");
        samples.push(tree.current());
    }
    samples
}
