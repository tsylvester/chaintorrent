//! Deterministic canonical JSON serializer for `AdmittedPlanDocument` under `test-support`.

#![allow(clippy::expect_used)]

use serde_json::{Map, Value};

use super::interface_document::{
    AdmittedPlanCompatibilityBinding, AdmittedPlanDocument, NarrowedPlanScalar, NarrowedPlanValue,
    NarrowedSettingsValue, StageSettingsMap,
};

fn scalar_to_json(scalar: &NarrowedPlanScalar) -> Value {
    match scalar {
        NarrowedPlanScalar::Bool(flag) => Value::Bool(*flag),
        NarrowedPlanScalar::UnsignedInt(value) => Value::Number((*value).into()),
        NarrowedPlanScalar::SignedInt(value) => Value::Number((*value).into()),
        NarrowedPlanScalar::Text(text) => Value::String(text.as_str().to_owned()),
    }
}

fn plan_value_to_json(value: &NarrowedPlanValue) -> Value {
    match value {
        NarrowedPlanValue::Scalar(scalar) => scalar_to_json(scalar),
        NarrowedPlanValue::ScalarList(items) => {
            Value::Array(items.iter().map(scalar_to_json).collect())
        }
    }
}

fn settings_value_to_json(value: &NarrowedSettingsValue) -> Value {
    match value {
        NarrowedSettingsValue::Scalar(scalar) => scalar_to_json(scalar),
        NarrowedSettingsValue::ScalarList(items) => {
            Value::Array(items.iter().map(scalar_to_json).collect())
        }
        NarrowedSettingsValue::Object(map) => settings_map_to_json(map),
    }
}

fn settings_map_to_json(map: &StageSettingsMap) -> Value {
    let mut object = Map::new();
    for (key, value) in map {
        object.insert(key.as_str().to_owned(), settings_value_to_json(value));
    }
    Value::Object(object)
}

fn compatibility_binding_to_json(binding: &AdmittedPlanCompatibilityBinding) -> Value {
    let mut object = Map::new();
    object.insert(
        "release_set_form".to_owned(),
        Value::String(binding.release_binding.release_set_form().name().to_owned()),
    );
    object.insert(
        "statement_form".to_owned(),
        Value::String(binding.release_binding.statement_form().name().to_owned()),
    );
    object.insert(
        "chain_forms".to_owned(),
        Value::String(binding.chain_forms.name().to_owned()),
    );
    object.insert(
        "kem".to_owned(),
        Value::String(binding.kem.name().to_owned()),
    );
    object.insert(
        "envelope".to_owned(),
        Value::String(binding.envelope.name().to_owned()),
    );
    object.insert(
        "proof".to_owned(),
        Value::String(binding.proof.name().to_owned()),
    );
    object.insert(
        "payload_cipher".to_owned(),
        Value::String(binding.payload_cipher.name().to_owned()),
    );
    object.insert(
        "kdf".to_owned(),
        Value::String(binding.kdf.name().to_owned()),
    );
    object.insert(
        "canonical_codec".to_owned(),
        Value::String(binding.canonical_codec.name().to_owned()),
    );
    if let Some(hash_to_scalar) = binding.release_binding.hash_to_scalar() {
        object.insert(
            "hash_to_scalar".to_owned(),
            Value::String(hash_to_scalar.name().to_owned()),
        );
    }
    if let Some(target_group_encoding) = binding.release_binding.target_group_encoding() {
        object.insert(
            "target_group_encoding".to_owned(),
            Value::String(target_group_encoding.name().to_owned()),
        );
    }
    Value::Object(object)
}

/// Deterministically serializes an [`AdmittedPlanDocument`] into canonical `v1` JSON for round-trip tests and fuzz seeding.
#[must_use]
pub fn render_admitted_plan_document_json_for_test(document: &AdmittedPlanDocument) -> String {
    let mut root = Map::new();
    root.insert(
        "schema_version".to_owned(),
        Value::String(document.schema_version().name().to_owned()),
    );
    root.insert(
        "plan_name".to_owned(),
        Value::String(document.plan_name().as_str().to_owned()),
    );
    if let Some(binding) = document.compatibility_suite() {
        root.insert(
            "compatibility_suite".to_owned(),
            compatibility_binding_to_json(&binding),
        );
    }
    let stages_json: Vec<Value> = document
        .stages()
        .values()
        .map(|stage| {
            let mut stage_obj = Map::new();
            stage_obj.insert(
                "stage_id".to_owned(),
                Value::String(stage.stage_id.as_str().to_owned()),
            );
            stage_obj.insert(
                "family".to_owned(),
                Value::String(stage.selection.family().name().to_owned()),
            );
            stage_obj.insert(
                "member".to_owned(),
                Value::String(stage.selection.member_name().to_owned()),
            );
            let mut params_obj = Map::new();
            for (key, value) in &stage.parameters {
                params_obj.insert(key.as_str().to_owned(), plan_value_to_json(value));
            }
            stage_obj.insert("parameters".to_owned(), Value::Object(params_obj));
            Value::Object(stage_obj)
        })
        .collect();
    root.insert("stages".to_owned(), Value::Array(stages_json));

    let edges_json: Vec<Value> = document
        .edges()
        .iter()
        .map(|edge| {
            let mut edge_obj = Map::new();
            edge_obj.insert(
                "from_stage".to_owned(),
                Value::String(edge.from_stage.as_str().to_owned()),
            );
            edge_obj.insert(
                "from_output_slot".to_owned(),
                Value::String(edge.from_output_slot.as_str().to_owned()),
            );
            edge_obj.insert(
                "to_stage".to_owned(),
                Value::String(edge.to_stage.as_str().to_owned()),
            );
            edge_obj.insert(
                "to_input_slot".to_owned(),
                Value::String(edge.to_input_slot.as_str().to_owned()),
            );
            Value::Object(edge_obj)
        })
        .collect();
    root.insert("edges".to_owned(), Value::Array(edges_json));

    if !document.member_settings().is_empty() {
        let mut settings_root = Map::new();
        for (stage_id, stage_settings) in document.member_settings() {
            settings_root.insert(
                stage_id.as_str().to_owned(),
                settings_map_to_json(stage_settings),
            );
        }
        root.insert("member_settings".to_owned(), Value::Object(settings_root));
    }

    serde_json::to_string(&Value::Object(root))
        .expect("canonical AdmittedPlanDocument value serializes to JSON")
}
